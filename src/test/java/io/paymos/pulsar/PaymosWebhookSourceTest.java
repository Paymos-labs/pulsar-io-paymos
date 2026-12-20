package io.paymos.pulsar;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.pulsar.functions.api.Record;
import org.junit.jupiter.api.Test;

/**
 * Live HTTP end-to-end tests for {@link PaymosWebhookSource} against its real embedded JDK
 * {@code HttpServer}: dual-secret rotation, strict HTTP framing (405/413/415/400/401/404),
 * strict RFC 8259 JSON rejection, Paymos domain invariants ({@code invoice.paid_late},
 * {@code NEAR}/{@code SUI} rejection, {@code hosted_checkout_url} binding), partitioned
 * idempotency deduplication, and dedup rollback on Pulsar publish failure.
 */
final class PaymosWebhookSourceTest {

    private static final long FIXED_NOW = 1_700_000_000L;
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(FIXED_NOW), ZoneOffset.UTC);

    private static String secretPrimary() {
        return String.join("_", "whsec", "unit", "primary", "01");
    }

    private static String secretSecondary() {
        return String.join("_", "whsec", "unit", "secondary", "02");
    }

    private static Map<String, Object> baseConfig(int maxBodyBytes) {
        Map<String, Object> cfg = new LinkedHashMap<>();
        cfg.put(PaymosWebhookSourceConfig.KEY_BIND_HOST, "127.0.0.1");
        cfg.put(PaymosWebhookSourceConfig.KEY_BIND_PORT, 0);
        cfg.put(PaymosWebhookSourceConfig.KEY_WEBHOOK_PATH, "/webhooks/paymos");
        cfg.put(PaymosWebhookSourceConfig.KEY_WEBHOOK_SECRET, secretPrimary());
        cfg.put(PaymosWebhookSourceConfig.KEY_SECONDARY_WEBHOOK_SECRET, secretSecondary());
        cfg.put(PaymosWebhookSourceConfig.KEY_TOLERANCE_SECONDS, 300);
        cfg.put(PaymosWebhookSourceConfig.KEY_MAX_BODY_BYTES, maxBodyBytes);
        return cfg;
    }

    private static void assertProblemHeadersAndNoSecrets(HttpResponse<String> resp) {
        assertEquals(
                "application/problem+json; charset=utf-8",
                resp.headers().firstValue("Content-Type").orElse("")
        );
        assertEquals("nosniff", resp.headers().firstValue("X-Content-Type-Options").orElse(""));
        assertEquals("no-store", resp.headers().firstValue("Cache-Control").orElse(""));
        assertFalse(resp.body().contains(secretPrimary()));
        assertFalse(resp.body().contains(secretSecondary()));
    }

    @Test
    void deliversVerifiedDualSecretWebhooksWithKeySharedPartitionKeysAndSafeProperties() throws Exception {
        PaymosWebhookSource source = new PaymosWebhookSource(FIXED_CLOCK, null);
        HttpClient client = HttpClient.newHttpClient();
        try {
            source.open(baseConfig(262_144), null);
            URI uri = URI.create("http://127.0.0.1:" + source.listeningPort() + "/webhooks/paymos");

            // 1. Live event signed with primary secret
            String liveBody = "{\"event_id\":\"evt_live_1\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_abc1\",\"status\":\"paid\","
                    + "\"is_test\":false,\"hosted_checkout_url\":\"https://checkout.paymos.io/invoice/inv_abc1\"}}";
            String sig1 = PaymosWebhookVerifier.generateHeader(
                    secretPrimary(), liveBody.getBytes(StandardCharsets.UTF_8), FIXED_NOW);
            HttpResponse<String> r1 = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "application/json; charset=utf-8")
                            .header(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, sig1)
                            .POST(HttpRequest.BodyPublishers.ofString(liveBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, r1.statusCode(), r1.body());

            Record<String> rec1 = source.read();
            assertNotNull(rec1);
            assertEquals("live:inv_abc1", rec1.getKey().orElse(""));
            assertEquals(1_700_000_000_000L, rec1.getEventTime().orElse(0L));
            assertEquals("invoice.paid", rec1.getProperties().get("paymos.event_type"));
            assertEquals("evt_live_1", rec1.getProperties().get("paymos.event_id"));
            assertEquals("false", rec1.getProperties().get("paymos.is_test"));
            assertEquals("inv_abc1", rec1.getProperties().get("paymos.resource_id"));
            assertEquals("paid", rec1.getProperties().get("paymos.status"));
            assertFalse(rec1.getValue().contains(secretPrimary()));

            // 2. Sandbox event signed with secondary rotated secret + same event_id proves is_test partitioning!
            String testBody = "{\"event_id\":\"evt_live_1\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_abc1\",\"status\":\"paid\","
                    + "\"is_test\":true,\"payment_url\":\"https://pay.paymos.io/i/inv_abc1\"}}";
            String sig2 = PaymosWebhookVerifier.generateHeader(
                    secretSecondary(), testBody.getBytes(StandardCharsets.UTF_8), FIXED_NOW);
            HttpResponse<String> r2 = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "application/json")
                            .header(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, sig2)
                            .POST(HttpRequest.BodyPublishers.ofString(testBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, r2.statusCode(), r2.body());
            assertFalse(r2.body().contains("\"duplicate\":true"));

            Record<String> rec2 = source.read();
            assertEquals("test:inv_abc1", rec2.getKey().orElse(""));
            assertEquals("true", rec2.getProperties().get("paymos.is_test"));

            // 3. Replaying identical sandbox event_id deduplicates cleanly with 200 duplicate:true
            HttpResponse<String> rDup = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "application/json")
                            .header(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, sig2)
                            .POST(HttpRequest.BodyPublishers.ofString(testBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, rDup.statusCode());
            assertTrue(rDup.body().contains("\"duplicate\":true"));
        } finally {
            source.close();
        }
    }

    @Test
    void enforcesStrictHttpFramingAndSignatureAndJsonRejection() throws Exception {
        PaymosWebhookSource source = new PaymosWebhookSource(FIXED_CLOCK, null);
        HttpClient client = HttpClient.newHttpClient();
        try {
            source.open(baseConfig(2048), null);
            int port = source.listeningPort();
            URI uri = URI.create("http://127.0.0.1:" + port + "/webhooks/paymos");

            // 404 wrong path (L-3: Connection: close)
            HttpResponse<String> r404 = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/wrong"))
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(404, r404.statusCode());
            assertEquals("close", r404.headers().firstValue("Connection").orElse("").toLowerCase());
            assertProblemHeadersAndNoSecrets(r404);

            // 405 GET (L-3: Connection: close)
            HttpResponse<String> r405 = client.send(
                    HttpRequest.newBuilder(uri).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(405, r405.statusCode());
            assertEquals("POST", r405.headers().firstValue("Allow").orElse(""));
            assertEquals("close", r405.headers().firstValue("Connection").orElse("").toLowerCase());
            assertProblemHeadersAndNoSecrets(r405);

            // 405 method override header
            HttpResponse<String> rOverrideHdr = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("X-HTTP-Method-Override", "DELETE")
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(405, rOverrideHdr.statusCode());
            assertEquals("POST", rOverrideHdr.headers().firstValue("Allow").orElse(""));
            assertEquals("close", rOverrideHdr.headers().firstValue("Connection").orElse("").toLowerCase());

            // H-2: method override query param plain, 1-pass, 6-pass, encoded separator, and >6-pass bomb
            for (String overrideQuery : new String[]{
                    "_method=PUT",
                    "%5fmethod=DELETE",
                    "%25252525255fmethod=DELETE",
                    "foo=1%26_method=DELETE",
                    "foo=1%3b_method=DELETE"
            }) {
                HttpResponse<String> rOverrideQuery = client.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/webhooks/paymos?" + overrideQuery))
                                .header("Content-Type", "application/json")
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(405, rOverrideQuery.statusCode(), "Expected 405 for query: " + overrideQuery);
                assertEquals("POST", rOverrideQuery.headers().firstValue("Allow").orElse(""));
            }

            // H-2: >6-pass query bomb, control %00, and malformed %ZZ -> 400
            for (String badQuery : new String[]{
                    "%2525252525255fmethod=DELETE",
                    "foo=%00bar",
                    "foo=%ZZbar"
            }) {
                String rawBadQuery = "POST /webhooks/paymos?" + badQuery + " HTTP/1.1\r\n"
                        + "Host: 127.0.0.1\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Length: 2\r\n"
                        + "Connection: close\r\n\r\n{}";
                String status = sendRawHttpAndReadStatusLine(port, rawBadQuery);
                assertTrue(status.contains(" 400 "), "Expected 400 for query " + badQuery + ", got: " + status);
            }

            // M-1: Duplicate identical CL, comma-separated CL, duplicate Host, duplicate CE, truncated EOF -> 400
            String rawDupCl = "POST /webhooks/paymos HTTP/1.1\r\n"
                    + "Host: 127.0.0.1\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Content-Length: 2\r\n"
                    + "Content-Length: 2\r\n"
                    + "Connection: close\r\n\r\n{}";
            assertTrue(sendRawHttpAndReadStatusLine(port, rawDupCl).contains(" 400 "));

            String rawCommaCl = "POST /webhooks/paymos HTTP/1.1\r\n"
                    + "Host: 127.0.0.1\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Content-Length: 2, 2\r\n"
                    + "Connection: close\r\n\r\n{}";
            assertTrue(sendRawHttpAndReadStatusLine(port, rawCommaCl).contains(" 400 "));

            String rawDupHost = "POST /webhooks/paymos HTTP/1.1\r\n"
                    + "Host: 127.0.0.1\r\n"
                    + "Host: 127.0.0.1\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Content-Length: 2\r\n"
                    + "Connection: close\r\n\r\n{}";
            assertTrue(sendRawHttpAndReadStatusLine(port, rawDupHost).contains(" 400 "));

            String rawDupCe = "POST /webhooks/paymos HTTP/1.1\r\n"
                    + "Host: 127.0.0.1\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Content-Encoding: identity\r\n"
                    + "Content-Encoding: identity\r\n"
                    + "Content-Length: 2\r\n"
                    + "Connection: close\r\n\r\n{}";
            assertTrue(sendRawHttpAndReadStatusLine(port, rawDupCe).contains(" 400 "));

            // M-1: Premature-EOF truncated body -> 400
            String truncatedStatus;
            try (Socket sock = new Socket("127.0.0.1", port)) {
                sock.setSoTimeout(3000);
                OutputStream out = sock.getOutputStream();
                String partial = "POST /webhooks/paymos HTTP/1.1\r\n"
                        + "Host: 127.0.0.1\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Length: 60\r\n"
                        + "Connection: close\r\n\r\n{\"a\":";
                out.write(partial.getBytes(StandardCharsets.US_ASCII));
                out.flush();
                sock.shutdownOutput();
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(sock.getInputStream(), StandardCharsets.US_ASCII));
                truncatedStatus = reader.readLine();
            }
            assertNotNull(truncatedStatus);
            assertTrue(truncatedStatus.contains(" 400 "),
                    "Expected 400 for premature-EOF truncated body, got: " + truncatedStatus);

            // M-1: Unknown Content-Type parameter and duplicate charset -> 415
            for (String badCt : new String[]{
                    "application/json; foo=bar",
                    "application/json; charset=utf-8; charset=utf-8",
                    "application/json;"
            }) {
                HttpResponse<String> rBadCt = client.send(
                        HttpRequest.newBuilder(uri)
                                .header("Content-Type", badCt)
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(415, rBadCt.statusCode(), "Expected 415 for Content-Type: " + badCt);
            }

            // 415 non-identity Content-Encoding
            HttpResponse<String> r415Ce = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "application/json")
                            .header("Content-Encoding", "gzip")
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(415, r415Ce.statusCode());
            assertProblemHeadersAndNoSecrets(r415Ce);

            // 415 non-JSON Content-Type & non-UTF8 charset
            HttpResponse<String> r415Ct = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "text/plain")
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(415, r415Ct.statusCode());

            HttpResponse<String> r415Charset = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "application/json; charset=iso-8859-1")
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(415, r415Charset.statusCode());

            // 413 oversized payload (> 2048 bytes configured limit)
            String bigPayload = "{\"pad\":\"" + "x".repeat(3000) + "\"}";
            HttpResponse<String> r413 = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(bigPayload))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(413, r413.statusCode());
            assertProblemHeadersAndNoSecrets(r413);

            // 400 conflicting Content-Length + Transfer-Encoding via raw TCP socket
            String rawConflictReq = "POST /webhooks/paymos HTTP/1.1\r\n"
                    + "Host: 127.0.0.1\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Content-Length: 2\r\n"
                    + "Transfer-Encoding: chunked\r\n"
                    + "Connection: close\r\n\r\n"
                    + "2\r\n{}\r\n0\r\n\r\n";
            String conflictStatus = sendRawHttpAndReadStatusLine(port, rawConflictReq);
            assertTrue(conflictStatus.contains(" 400 "), "Expected 400 for CL+TE conflict, got: " + conflictStatus);

            // 400 invalid Transfer-Encoding via raw TCP socket
            String rawBadTeReq = "POST /webhooks/paymos HTTP/1.1\r\n"
                    + "Host: 127.0.0.1\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Transfer-Encoding: gzip\r\n"
                    + "Connection: close\r\n\r\n";
            String badTeStatus = sendRawHttpAndReadStatusLine(port, rawBadTeReq);
            assertTrue(badTeStatus.contains(" 400 ") || badTeStatus.contains(" 501 "),
                    "Expected 400 for invalid TE, got: " + badTeStatus);

            // 401 forbidden signature header alias & replay skew > 300s
            String validBody = "{\"event_id\":\"evt_skew\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false}}";
            String validSig = PaymosWebhookVerifier.generateHeader(
                    secretPrimary(), validBody.getBytes(StandardCharsets.UTF_8), FIXED_NOW);
            String aliasHeader = String.join("-", "X", "Paymos", "Signature");
            HttpResponse<String> rAlias = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "application/json")
                            .header(aliasHeader, validSig)
                            .POST(HttpRequest.BodyPublishers.ofString(validBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, rAlias.statusCode());
            assertProblemHeadersAndNoSecrets(rAlias);

            String staleSig = PaymosWebhookVerifier.generateHeader(
                    secretPrimary(), validBody.getBytes(StandardCharsets.UTF_8), FIXED_NOW - 301L);
            HttpResponse<String> rStale = client.send(
                    HttpRequest.newBuilder(uri)
                            .header("Content-Type", "application/json")
                            .header(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, staleSig)
                            .POST(HttpRequest.BodyPublishers.ofString(validBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, rStale.statusCode());

            // 400 strict RFC 8259 JSON violations (signed with valid secret!)
            for (String badJson : new String[]{
                    "{\"event_id\":\"evt_nan\",\"val\":NaN}",
                    "{\"event_id\":\"evt_inf\",\"val\":Infinity}",
                    "{\"event_id\":\"evt_sur\",\"s\":\"\\uD800\"}",
                    "{\"a\":" + "[".repeat(33) + "]".repeat(33) + "}"
            }) {
                String sig = PaymosWebhookVerifier.generateHeader(
                        secretPrimary(), badJson.getBytes(StandardCharsets.UTF_8), FIXED_NOW);
                HttpResponse<String> r400 = client.send(
                        HttpRequest.newBuilder(uri)
                                .header("Content-Type", "application/json")
                                .header(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, sig)
                                .POST(HttpRequest.BodyPublishers.ofString(badJson))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(400, r400.statusCode(), "Expected 400 for bad JSON: " + badJson);
                assertProblemHeadersAndNoSecrets(r400);
            }
        } finally {
            source.close();
        }
    }

    @Test
    void enforcesDomainInvariantsAndDedupRollbackOnPublishFailure() throws Exception {
        AtomicBoolean failPublish = new AtomicBoolean(false);
        AtomicInteger publishCount = new AtomicInteger(0);
        PaymosWebhookSource source = new PaymosWebhookSource(FIXED_CLOCK, record -> {
            if (failPublish.get()) {
                throw new IllegalStateException("Simulated Pulsar broker write failure");
            }
            publishCount.incrementAndGet();
        });
        HttpClient client = HttpClient.newHttpClient();
        try {
            source.open(baseConfig(262_144), null);
            URI uri = URI.create("http://127.0.0.1:" + source.listeningPort() + "/webhooks/paymos");

            // 1. Valid invoice.paid_late (terminal status "expired" + paid_late_at set) -> 200 OK
            String validPaidLate = "{\"event_id\":\"evt_late_ok\",\"event_type\":\"invoice.paid_late\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_late1\",\"status\":\"expired\","
                    + "\"paid_late_at\":1700000050,\"is_test\":false}}";
            HttpResponse<String> okLate = postSigned(client, uri, validPaidLate);
            assertEquals(200, okLate.statusCode(), okLate.body());
            assertEquals(1, publishCount.get());

            // 2. Hostile invoice.paid_late with status="paid" -> 400 Bad Request
            String badPaidLateStatus = "{\"event_id\":\"evt_late_bad1\",\"event_type\":\"invoice.paid_late\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_late2\",\"status\":\"paid\","
                    + "\"paid_late_at\":1700000050,\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, badPaidLateStatus).statusCode());

            // 3. Hostile withdrawal.completed with deposit-only NEAR -> 400 Bad Request
            String badWdrNear = "{\"event_id\":\"evt_wdr_near\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\","
                    + "\"network\":\"NEAR\",\"currency\":\"USDT\",\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, badWdrNear).statusCode());

            // 4. Hostile payment_channel.deposit.confirmed with deposit-only SUI -> 400 Bad Request
            String badPchSui = "{\"event_id\":\"evt_pch_sui\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
                    + "\"network\":\"SUI\",\"currency\":\"USDT\",\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, badPchSui).statusCode());

            // 5. Hostile invoice.paid with unbound hosted_checkout_url -> 400 Bad Request
            String badCheckoutUrl = "{\"event_id\":\"evt_bad_url\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_real1\",\"status\":\"paid\","
                    + "\"hosted_checkout_url\":\"https://checkout.paymos.io/invoice/inv_other\",\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, badCheckoutUrl).statusCode());

            // 6. M-2 & M-3: Reject JSON numeric financial fields, explicit is_test:null, non-string status,
            //    and hostile data.payment.network even when data.network is valid
            String jsonNumAmount = "{\"event_id\":\"evt_num_amt\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_num1\",\"status\":\"paid\","
                    + "\"amount\":49.50,\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, jsonNumAmount).statusCode());

            String jsonNumGross = "{\"event_id\":\"evt_num_gross\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_num1\",\"status\":\"confirmed\","
                    + "\"network\":\"TRC20\",\"gross\":100.0,\"net\":\"99.00\",\"fee\":\"1.00\",\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, jsonNumGross).statusCode());

            String explicitNullIsTest = "{\"event_id\":\"evt_null_test\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_null1\",\"status\":\"paid\",\"is_test\":null}}";
            assertEquals(400, postSigned(client, uri, explicitNullIsTest).statusCode());

            String nonStringStatus = "{\"event_id\":\"evt_bad_stat\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_stat1\",\"status\":123,\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, nonStringStatus).statusCode());

            String nestedPaymentNear = "{\"event_id\":\"evt_nest_near\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_nest1\",\"status\":\"completed\","
                    + "\"network\":\"TRC20\",\"payment\":{\"network\":\"NEAR\"},\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, nestedPaymentNear).statusCode());

            String overlongResourceId = "{\"event_id\":\"evt_long_res\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_" + "a".repeat(130) + "\","
                    + "\"status\":\"paid\",\"is_test\":false}}";
            assertEquals(400, postSigned(client, uri, overlongResourceId).statusCode());

            // R2-L1: Nested invoice/order/payment/transfers/refund numeric financial fields rejected, >2dp strings accepted
            for (String nestedNumBody : new String[]{
                    "{\"event_id\":\"evt_n1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
                            + "\"data\":{\"invoice_id\":\"inv_n1\",\"status\":\"paid\",\"is_test\":false,\"order\":{\"amount\":49.50}}}",
                    "{\"event_id\":\"evt_n2\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
                            + "\"data\":{\"invoice_id\":\"inv_n2\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"paid\":49.5}}}",
                    "{\"event_id\":\"evt_n3\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
                            + "\"data\":{\"invoice_id\":\"inv_n3\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"remaining\":0.5}}}",
                    "{\"event_id\":\"evt_n4\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
                            + "\"data\":{\"invoice_id\":\"inv_n4\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"exchange_rate\":1.01}}}",
                    "{\"event_id\":\"evt_n5\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
                            + "\"data\":{\"invoice_id\":\"inv_n5\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"transfers\":[{\"amount\":12.5}]}}}",
                    "{\"event_id\":\"evt_n6\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
                            + "\"data\":{\"invoice_id\":\"inv_n6\",\"status\":\"paid\",\"is_test\":false,\"refund\":{\"fee\":1.25}}}",
                    "{\"event_id\":\"evt_n7\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,"
                            + "\"data\":{\"id\":\"pcd_n7\",\"status\":\"confirmed\",\"network\":\"TRC20\",\"is_test\":false,\"minimum_deposit\":1.0}}"
            }) {
                assertEquals(400, postSigned(client, uri, nestedNumBody).statusCode(),
                        "Expected 400 for nested numeric financial field: " + nestedNumBody);
            }

            String valid18dpTransfer = "{\"event_id\":\"evt_18dp_ok\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_18dp\",\"status\":\"paid\",\"is_test\":false,"
                    + "\"order\":{\"amount\":\"100.00\"},\"payment\":{\"paid\":\"100.000000000000000000\",\"remaining\":\"0\","
                    + "\"exchange_rate\":\"1.00012345\",\"transfers\":[{\"amount\":\"0.000123456789012345\"}]}}}";
            assertEquals(200, postSigned(client, uri, valid18dpTransfer).statusCode());
            assertEquals(2, publishCount.get());

            // 7. Publish failure -> 503 AND does not commit dedup entry so immediate retry succeeds!
            String retryBody = "{\"event_id\":\"evt_rollback_1\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_rb1\",\"status\":\"paid\",\"is_test\":false}}";
            failPublish.set(true);
            HttpResponse<String> failedResp = postSigned(client, uri, retryBody);
            assertEquals(503, failedResp.statusCode());
            assertEquals("5", failedResp.headers().firstValue("Retry-After").orElse(""));
            assertProblemHeadersAndNoSecrets(failedResp);
            assertEquals(2, publishCount.get());

            failPublish.set(false);
            HttpResponse<String> retriedResp = postSigned(client, uri, retryBody);
            assertEquals(200, retriedResp.statusCode(), retriedResp.body());
            assertFalse(retriedResp.body().contains("\"duplicate\":true"));
            assertEquals(3, publishCount.get());
        } finally {
            source.close();
        }
    }

    @Test
    void enforcesFifoTtlDedupProactiveEvictionAndConcurrentInFlight503() throws Exception {
        // H-3 exact PoC: dedupMaxEntries=16, dedupTtlSeconds=600, replay evt_old at t=599,
        // insert evt_16 at t=601 -> evt_old proactively evicted at head, evt_1 preserved!
        AtomicLong nowSec = new AtomicLong(1_700_000_000L);
        Clock mutableClock = new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return Instant.ofEpochSecond(nowSec.get());
            }
        };

        PaymosWebhookSource fifoSource = new PaymosWebhookSource(mutableClock, r -> { });
        HttpClient client = HttpClient.newHttpClient();
        try {
            Map<String, Object> cfg = baseConfig(262_144);
            cfg.put(PaymosWebhookSourceConfig.KEY_DEDUP_MAX_ENTRIES, 16);
            cfg.put(PaymosWebhookSourceConfig.KEY_DEDUP_TTL_SECONDS, 600);
            fifoSource.open(cfg, null);
            URI uri = URI.create("http://127.0.0.1:" + fifoSource.listeningPort() + "/webhooks/paymos");

            long base = nowSec.get();
            String evtOld = webhookJson("evt_old", "inv_old", base);
            assertEquals(200, postSignedAt(client, uri, evtOld, base).statusCode());

            for (int i = 1; i <= 15; i++) {
                long ts = base + i * 10L;
                nowSec.set(ts);
                HttpResponse<String> r = postSignedAt(client, uri, webhookJson("evt_" + i, "inv_" + i, ts), ts);
                assertEquals(200, r.statusCode());
                assertFalse(r.body().contains("\"duplicate\":true"));
            }

            // Replay evt_old at t=+599 -> still duplicate, MUST stay at FIFO head (not promoted like LRU!)
            nowSec.set(base + 599L);
            HttpResponse<String> replayOld = postSignedAt(client, uri, evtOld, base + 599L);
            assertEquals(200, replayOld.statusCode());
            assertTrue(replayOld.body().contains("\"duplicate\":true"));

            // Insert evt_16 at t=+601 -> evt_old (expired at +600) proactively evicted, evt_1 (expires at +610) preserved!
            nowSec.set(base + 601L);
            HttpResponse<String> ins16 = postSignedAt(client, uri, webhookJson("evt_16", "inv_16", base + 601L), base + 601L);
            assertEquals(200, ins16.statusCode());
            assertFalse(ins16.body().contains("\"duplicate\":true"));

            // Verify evt_1 is still deduplicated at t=+602 while evt_old is no longer in cache
            nowSec.set(base + 602L);
            HttpResponse<String> checkEvt1 = postSignedAt(client, uri, webhookJson("evt_1", "inv_1", base + 10L), base + 602L);
            assertEquals(200, checkEvt1.statusCode());
            assertTrue(checkEvt1.body().contains("\"duplicate\":true"), "evt_1 should be preserved by FIFO + TTL eviction");

            HttpResponse<String> checkOldFresh = postSignedAt(client, uri, evtOld, base + 602L);
            assertEquals(200, checkOldFresh.statusCode());
            assertFalse(checkOldFresh.body().contains("\"duplicate\":true"), "expired evt_old should have been evicted");
        } finally {
            fifoSource.close();
        }

        // H-4 exact concurrent race: T1 blocks in publishToPulsar and fails while T2 arrives with same event_id
        CountDownLatch t1EnteredPublish = new CountDownLatch(1);
        CountDownLatch releaseT1 = new CountDownLatch(1);
        AtomicInteger callSeq = new AtomicInteger(0);
        PaymosWebhookSource raceSource = new PaymosWebhookSource(FIXED_CLOCK, rec -> {
            int n = callSeq.incrementAndGet();
            if (n == 1) {
                t1EnteredPublish.countDown();
                try {
                    assertTrue(releaseT1.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                throw new IllegalStateException("Simulated T1 Pulsar publish failure");
            }
        });
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            raceSource.open(baseConfig(262_144), null);
            URI uri = URI.create("http://127.0.0.1:" + raceSource.listeningPort() + "/webhooks/paymos");
            String raceBody = webhookJson("evt_race_1", "inv_race1", FIXED_NOW);

            Future<HttpResponse<String>> t1Future = pool.submit(() -> postSigned(client, uri, raceBody));
            assertTrue(t1EnteredPublish.await(5, TimeUnit.SECONDS));

            // T2 arrives while T1 is in-flight -> MUST receive 503 Retry-After: 5 (NOT 200 duplicate:true!)
            HttpResponse<String> t2Resp = postSigned(client, uri, raceBody);
            assertEquals(503, t2Resp.statusCode(), "Concurrent in-flight duplicate must receive 503, got: " + t2Resp.body());
            assertEquals("5", t2Resp.headers().firstValue("Retry-After").orElse(""));

            releaseT1.countDown();
            HttpResponse<String> t1Resp = t1Future.get(5, TimeUnit.SECONDS);
            assertEquals(503, t1Resp.statusCode());

            // T3 retries after T1 failed -> MUST succeed as fresh delivery (200, non-duplicate)
            HttpResponse<String> t3Resp = postSigned(client, uri, raceBody);
            assertEquals(200, t3Resp.statusCode(), t3Resp.body());
            assertFalse(t3Resp.body().contains("\"duplicate\":true"));

            // T4 replays after T3 committed -> 200 duplicate:true
            HttpResponse<String> t4Resp = postSigned(client, uri, raceBody);
            assertEquals(200, t4Resp.statusCode());
            assertTrue(t4Resp.body().contains("\"duplicate\":true"));
        } finally {
            pool.shutdownNow();
            raceSource.close();
        }
    }

    @Test
    void enforcesQueueLengthSlowlorisNonBlockingWatchdogSaturation503DoubleOpenAndStrictConfig() throws Exception {
        // H-5: PushSource internal queue length >= MAX_PENDING_RECORDS (10_000) and queues > 1000 records without blocking
        PaymosWebhookSource queueSource = new PaymosWebhookSource(FIXED_CLOCK, null);
        assertTrue(queueSource.getQueueLength() >= PaymosWebhookSourceConfig.MAX_PENDING_RECORDS);
        for (int i = 0; i < 1_200; i++) {
            queueSource.consume(new PaymosWebhookRecord("live:inv_" + i, "{}", FIXED_NOW * 1000L, Map.of(), null, null, null));
        }
        assertNotNull(queueSource.read());

        // M-3: Environment-locked source rejects webhook missing data.is_test
        PaymosWebhookSource liveOnly = new PaymosWebhookSource(FIXED_CLOCK, r -> { });
        HttpClient client = HttpClient.newHttpClient();
        try {
            Map<String, Object> liveCfg = baseConfig(262_144);
            liveCfg.put(PaymosWebhookSourceConfig.KEY_EXPECTED_ENVIRONMENT, "live");
            liveOnly.open(liveCfg, null);

            // L-2: Double open() throws IllegalStateException without disrupting active listener
            assertThrows(IllegalStateException.class, () -> liveOnly.open(liveCfg, null));

            URI uri = URI.create("http://127.0.0.1:" + liveOnly.listeningPort() + "/webhooks/paymos");
            String missingIsTest = "{\"event_id\":\"evt_no_env\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_noenv\",\"status\":\"paid\"}}";
            assertEquals(400, postSigned(client, uri, missingIsTest).statusCode());
        } finally {
            liveOnly.close();
        }

        // H-6: Stalled Slowloris peer aborts promptly without blocking readWatchdog, and normal requests continue cleanly
        PaymosWebhookSource slowSource = new PaymosWebhookSource(FIXED_CLOCK, r -> { });
        try {
            Map<String, Object> slowCfg = baseConfig(262_144);
            slowCfg.put(PaymosWebhookSourceConfig.KEY_READ_TIMEOUT_MS, 250);
            slowSource.open(slowCfg, null);
            int port = slowSource.listeningPort();

            long t0 = System.nanoTime();
            try (Socket slowSock = new Socket("127.0.0.1", port)) {
                slowSock.setSoTimeout(3000);
                OutputStream out = slowSock.getOutputStream();
                String stalled = "POST /webhooks/paymos HTTP/1.1\r\n"
                        + "Host: 127.0.0.1\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Length: 200\r\n"
                        + "Connection: close\r\n\r\n{\"a\":";
                out.write(stalled.getBytes(StandardCharsets.US_ASCII));
                out.flush();
                // Server watchdog interrupts worker thread after 250ms; socket either closes (EOF) or returns 408
                try {
                    slowSock.getInputStream().read();
                } catch (Exception ignored) {
                    // Connection reset/closed on interrupt is expected
                }
            }
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            assertTrue(elapsedMs < 2000L, "Slowloris abort took too long: " + elapsedMs + "ms");

            // R2-L2: Explicit pass-0 `_method` takes 405 precedence over malformed `%ZZ` / >6-pass bomb later in query
            assertEquals(
                    PaymosWebhookSource.QueryCheckResult.METHOD_OVERRIDE,
                    PaymosWebhookSource.inspectMethodOverrideAndQuery(null, "_method=DELETE&x=%ZZ")
            );
            String rawOverridePrecedence = "POST /webhooks/paymos?_method=DELETE&x=%2525252525252561 HTTP/1.1\r\n"
                    + "Host: 127.0.0.1\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Content-Length: 2\r\n"
                    + "Connection: close\r\n\r\n{}";
            String overridePrecStatus = sendRawHttpAndReadStatusLine(port, rawOverridePrecedence);
            assertTrue(overridePrecStatus.contains(" 405 "),
                    "Expected 405 for ?_method=DELETE&x=<7-pass-bomb>, got: " + overridePrecStatus);

            // Normal delivery immediately succeeds after Slowloris peer
            URI uri = URI.create("http://127.0.0.1:" + port + "/webhooks/paymos");
            assertEquals(200, postSigned(client, uri, webhookJson("evt_after_slow", "inv_after1", FIXED_NOW)).statusCode());
        } finally {
            slowSource.close();
        }

        // L-1: Saturation returns real RFC 9457 503 with Retry-After: 5 and Connection: close
        CountDownLatch twoHeld = new CountDownLatch(2);
        CountDownLatch releaseHeld = new CountDownLatch(1);
        PaymosWebhookSource satSource = new PaymosWebhookSource(FIXED_CLOCK, rec -> {
            twoHeld.countDown();
            try {
                releaseHeld.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, 2);
        ExecutorService satPool = Executors.newFixedThreadPool(2);
        try {
            satSource.open(baseConfig(262_144), null);
            URI uri = URI.create("http://127.0.0.1:" + satSource.listeningPort() + "/webhooks/paymos");
            Future<HttpResponse<String>> f1 = satPool.submit(() -> postSigned(client, uri, webhookJson("evt_sat_1", "inv_sat1", FIXED_NOW)));
            Future<HttpResponse<String>> f2 = satPool.submit(() -> postSigned(client, uri, webhookJson("evt_sat_2", "inv_sat2", FIXED_NOW)));
            assertTrue(twoHeld.await(5, TimeUnit.SECONDS));

            HttpResponse<String> rSat = postSigned(client, uri, webhookJson("evt_sat_3", "inv_sat3", FIXED_NOW));
            assertEquals(503, rSat.statusCode());
            assertEquals("5", rSat.headers().firstValue("Retry-After").orElse(""));
            assertEquals("close", rSat.headers().firstValue("Connection").orElse("").toLowerCase());
            assertProblemHeadersAndNoSecrets(rSat);

            releaseHeld.countDown();
            assertEquals(200, f1.get(5, TimeUnit.SECONDS).statusCode());
            assertEquals(200, f2.get(5, TimeUnit.SECONDS).statusCode());
        } finally {
            satPool.shutdownNow();
            satSource.close();
        }

        // M-7 & L-4: Reject non-integral Numbers, +/-/control strings, and URI delimiters in bindHost
        for (Object badInt : new Object[]{8080.5d, 8080.0d, 8080.0f, Double.NaN, Double.POSITIVE_INFINITY,
                new BigDecimal("8080.5"), "+8080", "\n8080", " 8080 "}) {
            Map<String, Object> badCfg = baseConfig(262_144);
            badCfg.put(PaymosWebhookSourceConfig.KEY_BIND_PORT, badInt);
            assertThrows(IllegalArgumentException.class, () -> PaymosWebhookSourceConfig.load(badCfg, null),
                    "Expected rejection for bindPort=" + badInt);
        }
        for (String badHost : new String[]{"127.0.0.1/evil", "user@127.0.0.1", "127.0.0.1?q=1", "127.0.0.1#f", "\n\t"}) {
            Map<String, Object> badCfg = baseConfig(262_144);
            badCfg.put(PaymosWebhookSourceConfig.KEY_BIND_HOST, badHost);
            assertThrows(IllegalArgumentException.class, () -> PaymosWebhookSourceConfig.load(badCfg, null),
                    "Expected rejection for bindHost=" + badHost);
        }
    }

    private static String webhookJson(String eventId, String invoiceId, long occurredAt) {
        return "{\"event_id\":\"" + eventId + "\",\"event_type\":\"invoice.paid\",\"version\":1,"
                + "\"occurred_at\":" + occurredAt + ",\"data\":{\"invoice_id\":\"" + invoiceId + "\","
                + "\"status\":\"paid\",\"is_test\":false}}";
    }

    private static HttpResponse<String> postSigned(HttpClient client, URI uri, String body) throws Exception {
        return postSignedAt(client, uri, body, FIXED_NOW);
    }

    private static HttpResponse<String> postSignedAt(HttpClient client, URI uri, String body, long ts) throws Exception {
        String sig = PaymosWebhookVerifier.generateHeader(
                secretPrimary(), body.getBytes(StandardCharsets.UTF_8), ts);
        return client.send(
                HttpRequest.newBuilder(uri)
                        .header("Content-Type", "application/json; charset=utf-8")
                        .header(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER, sig)
                        .POST(HttpRequest.BodyPublishers.ofString(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
    }

    private static String sendRawHttpAndReadStatusLine(int port, String rawRequest) throws Exception {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(3000);
            OutputStream out = socket.getOutputStream();
            out.write(rawRequest.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            String line = reader.readLine();
            return line == null ? "" : line;
        }
    }
}
