package io.paymos.pulsar;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.pulsar.functions.api.Record;
import org.junit.jupiter.api.Test;

/**
 * Live end-to-end tests for {@link PaymosInvoiceSink} against a real loopback mock Paymos
 * {@link HttpServer}: HMAC-SHA256 request signing verification, {@code create_invoice},
 * {@code cancel_invoice}, {@code create_refund} (server-calculated fields only),
 * {@code create_payment_channel} (rejecting {@code NEAR}/{@code SUI}), redirect rejection,
 * {@code is_test == isSandbox} environment binding, {@code hosted_checkout_url} binding,
 * and clean Pulsar {@code ack()}/{@code fail()} semantics.
 */
final class PaymosInvoiceSinkTest {

    private static String testApiKey() {
        return String.join("_", "pk", "test", "sink", "demo");
    }

    private static String testApiSecret() {
        return String.join("_", "sk", "test", "sink", "sec1");
    }

    private static final class TrackingRecord implements Record<String> {
        private final String value;
        final AtomicInteger acks = new AtomicInteger(0);
        final AtomicInteger fails = new AtomicInteger(0);

        TrackingRecord(String value) {
            this.value = value;
        }

        @Override
        public String getValue() {
            return value;
        }

        @Override
        public void ack() {
            acks.incrementAndGet();
        }

        @Override
        public void fail() {
            fails.incrementAndGet();
        }
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static boolean verifyIncomingHmac(HttpExchange ex, String body) {
        String ts = ex.getRequestHeaders().getFirst(PaymosCatalog.REQUEST_TIMESTAMP_HEADER);
        String auth = ex.getRequestHeaders().getFirst(PaymosCatalog.AUTHORIZATION_HEADER);
        if (ts == null || auth == null) {
            return false;
        }
        String expected = PaymosSigner.authorizationHeader(
                testApiKey(),
                testApiSecret(),
                ts,
                ex.getRequestMethod(),
                ex.getRequestURI().getRawPath(),
                "",
                body
        );
        return expected.equals(auth);
    }

    private static Map<String, Object> sinkConfig(int port) {
        Map<String, Object> cfg = new LinkedHashMap<>();
        cfg.put(PaymosInvoiceSinkConfig.KEY_API_KEY, testApiKey());
        cfg.put(PaymosInvoiceSinkConfig.KEY_API_SECRET, testApiSecret());
        cfg.put(PaymosInvoiceSinkConfig.KEY_API_BASE_URL, "http://127.0.0.1:" + port);
        cfg.put(PaymosInvoiceSinkConfig.KEY_ALLOW_LOOPBACK_HTTP, true);
        cfg.put(PaymosInvoiceSinkConfig.KEY_DEFAULT_PROJECT_ID, "prj_default1");
        cfg.put(PaymosInvoiceSinkConfig.KEY_HTTP_TIMEOUT_MS, 5000);
        cfg.put(PaymosInvoiceSinkConfig.KEY_HTTP_MAX_RETRIES, 0);
        return cfg;
    }

    @Test
    void executesAllFourSignedActionsAndVerifiesRealMerchantApiWireContracts() throws Exception {
        AtomicReference<String> lastInvoiceBody = new AtomicReference<>();
        AtomicReference<String> lastRefundBody = new AtomicReference<>();
        AtomicReference<String> lastCancelBody = new AtomicReference<>();
        AtomicReference<String> lastChannelBody = new AtomicReference<>();
        AtomicInteger requestCount = new AtomicInteger(0);

        HttpServer mockApi = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockApi.createContext("/", ex -> {
            try (ex) {
                requestCount.incrementAndGet();
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                if (!verifyIncomingHmac(ex, body)) {
                    sendJson(ex, 401, "{\"type\":\"about:blank\",\"title\":\"Unauthorized\",\"status\":401,\"detail\":\"Bad HMAC\",\"code\":\"authentication\"}");
                    return;
                }
                String path = ex.getRequestURI().getRawPath();
                if ("/v1/invoices".equals(path)) {
                    lastInvoiceBody.set(body);
                    sendJson(ex, 201, "{\"invoice_id\":\"inv_created_1\",\"project_id\":\"prj_default1\","
                            + "\"status\":\"awaiting_client\",\"is_test\":true,"
                            + "\"hosted_checkout_url\":\"https://checkout.paymos.io/invoice/inv_created_1\"}");
                } else if ("/v1/invoices/inv_created_1/cancel".equals(path)) {
                    lastCancelBody.set(body);
                    sendJson(ex, 200, "{\"invoice_id\":\"inv_created_1\",\"status\":\"cancelled\",\"is_test\":true}");
                } else if ("/v1/refunds".equals(path)) {
                    lastRefundBody.set(body);
                    sendJson(ex, 201, "{\"withdrawal_id\":\"wdr_ref_1\",\"invoice_id\":\"inv_created_1\","
                            + "\"mode\":\"full\",\"status\":\"created\",\"network\":\"TON\",\"is_test\":true}");
                } else if ("/v1/payment-channels".equals(path)) {
                    lastChannelBody.set(body);
                    sendJson(ex, 201, "{\"id\":\"pch_1\",\"project_id\":\"prj_default1\",\"external_id\":\"cust-42\","
                            + "\"status\":\"active\",\"is_accepting_payments\":true,\"is_fully_provisioned\":true,"
                            + "\"is_test\":true,\"networks\":[{\"network\":\"TRC20\",\"status\":\"active\","
                            + "\"address\":\"TTestAddr1234567890123456789012345\","
                            + "\"tokens\":[{\"symbol\":\"USDT\",\"minimum_deposit\":\"1.00\"}]}]}");
                } else {
                    sendJson(ex, 404, "{\"type\":\"about:blank\",\"title\":\"Not Found\",\"status\":404,\"detail\":\"Missing\"}");
                }
            }
        });
        mockApi.start();

        List<String> successes = new ArrayList<>();
        List<PaymosInvoiceSink.SinkFailure> failures = new ArrayList<>();
        PaymosInvoiceSink sink = new PaymosInvoiceSink(new PaymosInvoiceSink.SinkEventListener() {
            @Override
            public void onSuccess(Record<String> record, String action, String resourceId, String checkoutUrl) {
                successes.add(action + ":" + resourceId);
            }

            @Override
            public void onFailure(Record<String> record, PaymosInvoiceSink.SinkFailure failure) {
                failures.add(failure);
            }
        });

        try {
            sink.open(sinkConfig(mockApi.getAddress().getPort()), null);

            // 1. create_invoice (crypto + network lock, products with non-negative unit_amount="0.00")
            TrackingRecord r1 = new TrackingRecord(
                    "{\"action\":\"create_invoice\",\"amount\":\"49.50\",\"currency\":\"USDT\","
                            + "\"external_order_id\":\"ord-1\",\"network\":\"TRC20\",\"customer_fee_percent\":50,"
                            + "\"client_id\":\"cust-1\",\"products\":[{\"title\":\"Starter\",\"description\":\"Free add-on\","
                            + "\"quantity\":1,\"unit_amount\":\"0.00\"}]}");
            sink.write(r1);
            assertEquals(1, r1.acks.get());
            assertEquals(0, r1.fails.get());
            assertTrue(lastInvoiceBody.get().contains("\"external_order_id\":\"ord-1\""));
            assertTrue(lastInvoiceBody.get().contains("\"unit_amount\":\"0.00\""));

            // 2. cancel_invoice (requires non-empty reason <= 500 chars matching CancelInvoiceRequest.cs)
            TrackingRecord r2 = new TrackingRecord(
                    "{\"action\":\"cancel_invoice\",\"invoice_id\":\"inv_created_1\",\"reason\":\"Customer cancelled\"}");
            sink.write(r2);
            assertEquals(1, r2.acks.get());
            assertEquals("{\"reason\":\"Customer cancelled\"}", lastCancelBody.get());

            // 3. create_refund (strict server-calculated payload; allows up to 200 chars and wgt_ prefix per Withdrawal.MaxExternalOrderIdLength)
            TrackingRecord r3 = new TrackingRecord(
                    "{\"action\":\"create_refund\",\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"external_order_id\":\"ref-1\"}");
            sink.write(r3);
            assertEquals(1, r3.acks.get());
            assertEquals("{\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"external_order_id\":\"ref-1\"}", lastRefundBody.get());

            String refundExt200 = "wgt_" + "r".repeat(196);
            TrackingRecord r3LongWgt = new TrackingRecord(
                    "{\"action\":\"create_refund\",\"invoice_id\":\"inv_created_1\",\"mode\":\"overpayment\",\"external_order_id\":\""
                            + refundExt200 + "\"}");
            sink.write(r3LongWgt);
            assertEquals(1, r3LongWgt.acks.get());
            assertEquals(0, r3LongWgt.fails.get());
            assertTrue(lastRefundBody.get().contains(refundExt200));

            // 4. create_payment_channel (ONLY {project_id, external_id} per CreatePaymentChannelRequest.cs)
            TrackingRecord r4 = new TrackingRecord(
                    "{\"action\":\"create_payment_channel\",\"external_id\":\"cust-42\"}");
            sink.write(r4);
            assertEquals(1, r4.acks.get());
            assertEquals("{\"project_id\":\"prj_default1\",\"external_id\":\"cust-42\"}", lastChannelBody.get());

            assertEquals(List.of(
                    "create_invoice:inv_created_1",
                    "cancel_invoice:inv_created_1",
                    "create_refund:wdr_ref_1",
                    "create_refund:wdr_ref_1",
                    "create_payment_channel:pch_1"
            ), successes);
            assertTrue(failures.isEmpty());

            // 5. Permanent client-side validation rejections -> dead-letter hook + ack() without HTTP call
            int beforeCalls = requestCount.get();
            List<String> invalidCommands = List.of(
                    // Missing external_order_id, wgt_* prefix, or fiat + network on create_invoice (R2-M1)
                    "{\"action\":\"create_invoice\",\"amount\":\"10.00\",\"currency\":\"USD\"}",
                    "{\"action\":\"create_invoice\",\"amount\":\"10.00\",\"currency\":\"USD\",\"external_order_id\":\"wgt_bad1\"}",
                    "{\"action\":\"create_invoice\",\"amount\":\"10.00\",\"currency\":\"USD\",\"external_order_id\":\"ord-fiat-net\",\"network\":\"TRC20\"}",
                    // M-2: JSON floats / scientific notation rejected on financial fields
                    "{\"action\":\"create_invoice\",\"amount\":49.50,\"currency\":\"USD\",\"external_order_id\":\"ord-f1\"}",
                    "{\"action\":\"create_invoice\",\"amount\":1e2,\"currency\":\"USD\",\"external_order_id\":\"ord-f2\"}",
                    "{\"action\":\"create_invoice\",\"amount\":10.0,\"currency\":\"USD\",\"external_order_id\":\"ord-f3\"}",
                    // cancel_invoice missing reason or > 500 chars
                    "{\"action\":\"cancel_invoice\",\"invoice_id\":\"inv_created_1\"}",
                    "{\"action\":\"cancel_invoice\",\"invoice_id\":\"inv_created_1\",\"reason\":\"" + "x".repeat(501) + "\"}",
                    // M-4 / R2-M1: create_refund strict allowlist + 201-char overflow
                    "{\"action\":\"create_refund\",\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"external_order_id\":\"" + "r".repeat(201) + "\"}",
                    "{\"action\":\"create_refund\",\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"external_order_id\":\"ref-b1\",\"amount\":null}",
                    "{\"action\":\"create_refund\",\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"external_order_id\":\"ref-b2\",\"recipient_address\":\"T123\"}",
                    "{\"action\":\"create_refund\",\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"external_order_id\":\"ref-b3\",\"to_address\":\"T123\"}",
                    "{\"action\":\"create_refund\",\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"external_order_id\":\"ref-b4\",\"asset\":\"USDT\"}",
                    // create_payment_channel rejects missing external_id & legacy network/currency fields
                    "{\"action\":\"create_payment_channel\",\"project_id\":\"prj_default1\"}",
                    "{\"action\":\"create_payment_channel\",\"project_id\":\"prj_default1\",\"external_id\":\"c1\",\"network\":\"TRC20\"}",
                    "{\"action\":\"create_payment_channel\",\"project_id\":\"prj_default1\",\"external_id\":\"c1\",\"currency\":\"USDT\"}"
            );
            for (String badCmd : invalidCommands) {
                TrackingRecord badRec = new TrackingRecord(badCmd);
                sink.write(badRec);
                assertEquals(1, badRec.acks.get(), "Expected ack() on invalid command: " + badCmd);
                assertEquals(0, badRec.fails.get(), "Expected 0 fails on invalid command: " + badCmd);
            }

            assertEquals(beforeCalls, requestCount.get(), "Invalid commands must not call Paymos API");
            assertEquals(invalidCommands.size(), failures.size());
            assertTrue(failures.stream().noneMatch(PaymosInvoiceSink.SinkFailure::transientError));
        } finally {
            sink.close();
            mockApi.stop(0);
        }
    }

    @Test
    void enforcesRedirectRejectionIsTestGuardCheckoutBindingAndAckVsFailSemantics() throws Exception {
        AtomicReference<String> mode = new AtomicReference<>("redirect");

        HttpServer mockApi = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockApi.createContext("/", ex -> {
            try (ex) {
                ex.getRequestBody().readAllBytes();
                switch (mode.get()) {
                    case "redirect" -> {
                        ex.getResponseHeaders().set("Location", "https://evil.test/steal");
                        ex.sendResponseHeaders(302, -1);
                    }
                    case "is_test_mismatch" -> sendJson(ex, 201,
                            "{\"invoice_id\":\"inv_live_leak\",\"status\":\"awaiting_client\",\"is_test\":false,"
                                    + "\"hosted_checkout_url\":\"https://checkout.paymos.io/invoice/inv_live_leak\"}");
                    case "unbound_checkout" -> sendJson(ex, 201,
                            "{\"invoice_id\":\"inv_real_1\",\"status\":\"awaiting_client\",\"is_test\":true,"
                                    + "\"hosted_checkout_url\":\"https://checkout.paymos.io/invoice/inv_hijack\"}");
                    case "http_409" -> sendJson(ex, 409,
                            "{\"type\":\"about:blank\",\"title\":\"Conflict\",\"status\":409,"
                                    + "\"detail\":\"Duplicate order with " + testApiSecret() + "\",\"code\":\"conflict\"}");
                    case "http_429" -> sendJson(ex, 429,
                            "{\"type\":\"about:blank\",\"title\":\"Too Many Requests\",\"status\":429,"
                                    + "\"detail\":\"Slow down\",\"code\":\"rate_limit\"}");
                    case "http_503" -> sendJson(ex, 503,
                            "{\"type\":\"about:blank\",\"title\":\"Unavailable\",\"status\":503,"
                                    + "\"detail\":\"Upstream busy\",\"code\":\"unavailable\"}");
                    case "http_502_non_utf8" -> {
                        byte[] rawNonUtf8 = new byte[]{(byte) 0xFF, (byte) 0xFE, 0x3C, 0x68, 0x74, 0x6D, 0x6C, 0x3E, (byte) 0x80};
                        ex.getResponseHeaders().set("Content-Type", "text/html");
                        ex.sendResponseHeaders(502, rawNonUtf8.length);
                        try (OutputStream out = ex.getResponseBody()) {
                            out.write(rawNonUtf8);
                        }
                    }
                    case "http_200_non_utf8" -> {
                        byte[] rawNonUtf8 = new byte[]{(byte) 0xFF, (byte) 0xFE, (byte) 0x80};
                        ex.getResponseHeaders().set("Content-Type", "application/json");
                        ex.sendResponseHeaders(200, rawNonUtf8.length);
                        try (OutputStream out = ex.getResponseBody()) {
                            out.write(rawNonUtf8);
                        }
                    }
                    case "is_test_null_cancel" -> sendJson(ex, 200,
                            "{\"invoice_id\":\"inv_created_1\",\"status\":\"cancelled\",\"is_test\":null}");
                    case "channel_near_resp" -> sendJson(ex, 201,
                            "{\"id\":\"pch_bad1\",\"project_id\":\"prj_default1\",\"external_id\":\"cust-1\","
                                    + "\"status\":\"active\",\"is_test\":true,\"networks\":[{\"network\":\"NEAR\","
                                    + "\"status\":\"active\",\"address\":\"a.near\",\"tokens\":[{\"symbol\":\"USDT\",\"minimum_deposit\":\"1.00\"}]}]}");
                    case "channel_bad_token_resp" -> sendJson(ex, 201,
                            "{\"id\":\"pch_bad2\",\"project_id\":\"prj_default1\",\"external_id\":\"cust-1\","
                                    + "\"status\":\"active\",\"is_test\":true,\"networks\":[{\"network\":\"TRC20\","
                                    + "\"status\":\"active\",\"address\":\"T123\",\"tokens\":[{\"symbol\":\"BTC\",\"minimum_deposit\":\"0.001\"}]}]}");
                    case "refund_missing_is_test" -> sendJson(ex, 201,
                            "{\"withdrawal_id\":\"wdr_noenv\",\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"status\":\"created\"}");
                    default -> sendJson(ex, 500, "{}");
                }
            }
        });
        mockApi.start();

        List<PaymosInvoiceSink.SinkFailure> failures = new ArrayList<>();
        PaymosInvoiceSink sink = new PaymosInvoiceSink(new PaymosInvoiceSink.SinkEventListener() {
            @Override
            public void onFailure(Record<String> record, PaymosInvoiceSink.SinkFailure failure) {
                failures.add(failure);
            }
        });

        try {
            sink.open(sinkConfig(mockApi.getAddress().getPort()), null);
            String cmd = "{\"action\":\"create_invoice\",\"amount\":\"10.00\",\"currency\":\"USD\",\"external_order_id\":\"ord-x\"}";

            // 1. Redirect rejected -> permanent failure + ack()
            mode.set("redirect");
            TrackingRecord rRedir = new TrackingRecord(cmd);
            sink.write(rRedir);
            assertEquals(1, rRedir.acks.get());
            assertEquals(0, rRedir.fails.get());

            // 2. is_test == false with pk_test_* key -> permanent failure + ack()
            mode.set("is_test_mismatch");
            TrackingRecord rEnv = new TrackingRecord(cmd);
            sink.write(rEnv);
            assertEquals(1, rEnv.acks.get());
            assertEquals(0, rEnv.fails.get());

            // 3. hosted_checkout_url not bound to invoice_id -> permanent failure + ack()
            mode.set("unbound_checkout");
            TrackingRecord rUrl = new TrackingRecord(cmd);
            sink.write(rUrl);
            assertEquals(1, rUrl.acks.get());
            assertEquals(0, rUrl.fails.get());

            // 4. Permanent HTTP 409 -> ack() + zero secret leak in failure message
            mode.set("http_409");
            TrackingRecord r409 = new TrackingRecord(cmd);
            sink.write(r409);
            assertEquals(1, r409.acks.get());
            assertEquals(0, r409.fails.get());
            assertFalse(failures.get(failures.size() - 1).safeMessage().contains(testApiSecret()));

            // 5. Transient HTTP 429 -> fail() for Pulsar retry!
            mode.set("http_429");
            TrackingRecord r429 = new TrackingRecord(cmd);
            sink.write(r429);
            assertEquals(0, r429.acks.get());
            assertEquals(1, r429.fails.get());
            assertTrue(failures.get(failures.size() - 1).transientError());

            // 6. Transient HTTP 503 -> fail() for Pulsar retry!
            mode.set("http_503");
            TrackingRecord r503 = new TrackingRecord(cmd);
            sink.write(r503);
            assertEquals(0, r503.acks.get());
            assertEquals(1, r503.fails.get());
            assertTrue(failures.get(failures.size() - 1).transientError());

            // 7. M-8: Non-UTF-8 502 proxy error page MUST preserve 502 status & retriable=true -> fail()!
            mode.set("http_502_non_utf8");
            TrackingRecord r502BadUtf8 = new TrackingRecord(cmd);
            sink.write(r502BadUtf8);
            assertEquals(0, r502BadUtf8.acks.get());
            assertEquals(1, r502BadUtf8.fails.get());
            assertEquals(502, failures.get(failures.size() - 1).statusCode());
            assertTrue(failures.get(failures.size() - 1).transientError());

            // 8. M-8: Non-UTF-8 200 OK still fails closed as non-retriable -> ack()
            mode.set("http_200_non_utf8");
            TrackingRecord r200BadUtf8 = new TrackingRecord(cmd);
            sink.write(r200BadUtf8);
            assertEquals(1, r200BadUtf8.acks.get());
            assertEquals(0, r200BadUtf8.fails.get());
            assertFalse(failures.get(failures.size() - 1).transientError());

            // 9. M-5: Explicit "is_test": null rejected even when optional (cancel)
            mode.set("is_test_null_cancel");
            TrackingRecord rNullIsTest = new TrackingRecord(
                    "{\"action\":\"cancel_invoice\",\"invoice_id\":\"inv_created_1\",\"reason\":\"dup\"}");
            sink.write(rNullIsTest);
            assertEquals(1, rNullIsTest.acks.get());
            assertEquals(0, rNullIsTest.fails.get());
            assertFalse(failures.get(failures.size() - 1).transientError());

            // 10. PaymentChannelResponse rejects deposit-only NEAR in networks[] and unsupported BTC in tokens[]
            String chanCmd = "{\"action\":\"create_payment_channel\",\"external_id\":\"cust-1\"}";
            mode.set("channel_near_resp");
            TrackingRecord rNearChan = new TrackingRecord(chanCmd);
            sink.write(rNearChan);
            assertEquals(1, rNearChan.acks.get());
            assertEquals(0, rNearChan.fails.get());

            mode.set("channel_bad_token_resp");
            TrackingRecord rBadTokChan = new TrackingRecord(chanCmd);
            sink.write(rBadTokChan);
            assertEquals(1, rBadTokChan.acks.get());
            assertEquals(0, rBadTokChan.fails.get());

            // 11. R2-M1: RefundStatusContract requires boolean is_test on createRefund response
            mode.set("refund_missing_is_test");
            TrackingRecord rRefundNoEnv = new TrackingRecord(
                    "{\"action\":\"create_refund\",\"invoice_id\":\"inv_created_1\",\"mode\":\"full\",\"external_order_id\":\"ref-noenv\"}");
            sink.write(rRefundNoEnv);
            assertEquals(1, rRefundNoEnv.acks.get());
            assertEquals(0, rRefundNoEnv.fails.get());
            assertFalse(failures.get(failures.size() - 1).transientError());
        } finally {
            sink.close();
            mockApi.stop(0);
        }
    }

    @Test
    void guardsThrowingListenersAndUnexpectedRuntimeExceptionsAndClientCloseLifecycle() throws Exception {
        HttpServer mockApi = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockApi.createContext("/", ex -> {
            try (ex) {
                ex.getRequestBody().readAllBytes();
                sendJson(ex, 201, "{\"invoice_id\":\"inv_ok_1\",\"project_id\":\"prj_default1\","
                        + "\"status\":\"awaiting_client\",\"is_test\":true,"
                        + "\"hosted_checkout_url\":\"https://checkout.paymos.io/invoice/inv_ok_1\"}");
            }
        });
        mockApi.start();

        // H-7: Throwing listeners MUST NOT prevent record.ack() or record.fail()
        PaymosInvoiceSink throwingListenerSink = new PaymosInvoiceSink(new PaymosInvoiceSink.SinkEventListener() {
            @Override
            public void onSuccess(Record<String> record, String action, String resourceId, String checkoutUrl) {
                throw new IllegalStateException("Listener onSuccess boom with " + testApiSecret());
            }

            @Override
            public void onFailure(Record<String> record, PaymosInvoiceSink.SinkFailure failure) {
                throw new IllegalStateException("Listener onFailure boom with " + testApiSecret());
            }
        });
        try {
            Map<String, Object> cfg = sinkConfig(mockApi.getAddress().getPort());
            throwingListenerSink.open(cfg, null);
            // R2-L2: Double open() throws IllegalStateException without leaking clients
            assertThrows(IllegalStateException.class, () -> throwingListenerSink.open(cfg, null));

            TrackingRecord okRec = new TrackingRecord(
                    "{\"action\":\"create_invoice\",\"amount\":\"10.00\",\"currency\":\"USD\",\"external_order_id\":\"ord-h7-ok\"}");
            throwingListenerSink.write(okRec);
            assertEquals(1, okRec.acks.get(), "Throwing onSuccess listener must not skip ack()");
            assertEquals(0, okRec.fails.get());

            TrackingRecord poisonRec = new TrackingRecord("not-json");
            throwingListenerSink.write(poisonRec);
            assertEquals(1, poisonRec.acks.get(), "Throwing onFailure listener must not skip ack() on poison pill");
            assertEquals(0, poisonRec.fails.get());

            // H-7: Unexpected RuntimeException inside write() fails record cleanly instead of leaking out
            AtomicInteger unexpectedFails = new AtomicInteger(0);
            Record<String> throwingRecord = new Record<>() {
                @Override
                public String getValue() {
                    throw new IllegalStateException("Unexpected NPE with " + testApiSecret());
                }

                @Override
                public void fail() {
                    unexpectedFails.incrementAndGet();
                }
            };
            throwingListenerSink.write(throwingRecord);
            assertEquals(1, unexpectedFails.get(), "Unexpected RuntimeException must call record.fail()");
        } finally {
            throwingListenerSink.close();
            mockApi.stop(0);
        }

        // M-6: PaymosApiClient AutoCloseable lifecycle (including overflow pool >16 clients)
        try (PaymosApiClient client = new PaymosApiClient(
                "http://127.0.0.1:8080", true, testApiKey(), testApiSecret(), Duration.ofMillis(1001), 0)) {
            assertFalse(client.isClosed());
        }
        for (int i = 0; i < 20; i++) {
            PaymosApiClient c = new PaymosApiClient(
                    "http://127.0.0.1:8080", true, testApiKey(), testApiSecret(), Duration.ofMillis(1500 + i), 0);
            c.close();
            assertTrue(c.isClosed());
            assertThrows(IllegalStateException.class, c::fetchServerTime);
        }
    }

    @Test
    void sinkConfigRejectsLoopbackWithoutOptInPayoutKeysBadNumbersAndControlChars() {
        Map<String, Object> noOptIn = Map.of(
                PaymosInvoiceSinkConfig.KEY_API_KEY, testApiKey(),
                PaymosInvoiceSinkConfig.KEY_API_SECRET, testApiSecret(),
                PaymosInvoiceSinkConfig.KEY_API_BASE_URL, "http://127.0.0.1:8080"
        );
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceSinkConfig.load(noOptIn, null));

        Map<String, Object> payoutKeyCfg = Map.of(
                PaymosInvoiceSinkConfig.KEY_API_KEY, String.join("_", "rk", "test", "payout1"),
                PaymosInvoiceSinkConfig.KEY_API_SECRET, testApiSecret()
        );
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceSinkConfig.load(payoutKeyCfg, null));

        Map<String, Object> stringBool = Map.of(
                PaymosInvoiceSinkConfig.KEY_API_KEY, testApiKey(),
                PaymosInvoiceSinkConfig.KEY_API_SECRET, testApiSecret(),
                PaymosInvoiceSinkConfig.KEY_ALLOW_LOOPBACK_HTTP, "true"
        );
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceSinkConfig.load(stringBool, null));

        // M-7: Non-integral numbers and +/-/control strings rejected
        for (Object badTimeout : new Object[]{5000.5d, 5000.0d, 5000.0f, Double.NaN, Double.POSITIVE_INFINITY,
                new BigDecimal("5000.5"), "+5000", "\n5000", " 5000 "}) {
            Map<String, Object> cfg = new LinkedHashMap<>();
            cfg.put(PaymosInvoiceSinkConfig.KEY_API_KEY, testApiKey());
            cfg.put(PaymosInvoiceSinkConfig.KEY_API_SECRET, testApiSecret());
            cfg.put(PaymosInvoiceSinkConfig.KEY_HTTP_TIMEOUT_MS, badTimeout);
            assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceSinkConfig.load(cfg, null),
                    "Expected rejection for httpTimeoutMs=" + badTimeout);
        }

        // L-4: Control chars in optional config/request strings rejected before isBlank()
        Map<String, Object> ctrlProj = Map.of(
                PaymosInvoiceSinkConfig.KEY_API_KEY, testApiKey(),
                PaymosInvoiceSinkConfig.KEY_API_SECRET, testApiSecret(),
                PaymosInvoiceSinkConfig.KEY_DEFAULT_PROJECT_ID, "\n\t"
        );
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceSinkConfig.load(ctrlProj, null));

        Map<String, Object> ctrlReason = Map.of(
                PaymosInvoiceSinkConfig.KEY_API_KEY, testApiKey(),
                PaymosInvoiceSinkConfig.KEY_API_SECRET, testApiSecret(),
                PaymosInvoiceSinkConfig.KEY_DEFAULT_CANCEL_REASON, "\r\n"
        );
        assertThrows(IllegalArgumentException.class, () -> PaymosInvoiceSinkConfig.load(ctrlReason, null));

        assertThrows(IllegalArgumentException.class, () -> new PaymosApiClient.CreateInvoiceRequest(
                "prj_1", "10.00", "USD", "ord-1", "\n\t", null, null, null));
        assertThrows(IllegalArgumentException.class, () -> new PaymosApiClient.CreateInvoiceRequest(
                "prj_1", "10.00", "USD", "ord-1", null, null, "\r\n", null));
    }
}
