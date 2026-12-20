package io.paymos.pulsar;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Verifies Paymos canonical catalogs, monotonic invoice status transitions, Hosted Checkout URL
 * allowlist &amp; invoice binding, loopback API origin opt-in, credential role/environment guards,
 * strict RFC 8259 JSON limits, and {@code META-INF/services/pulsar-io.yaml} connector metadata.
 */
final class PaymosCatalogAndUrlTest {

    @Test
    void enforcesExactAssetsNetworksFiatsStatusesAndEvents() {
        // 4 stablecoins (2dp) strictly separate from gold-backed XAUT (6dp)
        assertEquals(List.of("USDT", "USDC", "USD1", "DAI"), PaymosCatalog.STABLECOINS);
        assertEquals(List.of("XAUT"), PaymosCatalog.GOLD_BACKED_ASSETS);
        assertEquals(5, PaymosCatalog.SUPPORTED_ASSETS.size());
        for (String sc : PaymosCatalog.STABLECOINS) {
            assertTrue(PaymosCatalog.isStablecoin(sc));
            assertFalse(PaymosCatalog.isGoldBackedAsset(sc));
            assertEquals(2, PaymosCatalog.getCurrencyDecimals(sc));
        }
        assertFalse(PaymosCatalog.isStablecoin("XAUT"));
        assertTrue(PaymosCatalog.isGoldBackedAsset("XAUT"));
        assertEquals(6, PaymosCatalog.getCurrencyDecimals("XAUT"));

        // Exact 45 ISO 4217 fiats (4 x 0dp, 2 x 3dp, 39 x 2dp)
        assertEquals(45, PaymosCatalog.FIAT_CURRENCIES.size());
        long zeroDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 0).count();
        long twoDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 2).count();
        long threeDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 3).count();
        assertEquals(4, zeroDp);
        assertEquals(39, twoDp);
        assertEquals(2, threeDp);
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("JPY"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("KRW"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("VND"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("CLP"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("BHD"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("KWD"));
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("USD"));

        // Amount decimal validation
        assertEquals("1000", PaymosCatalog.validateInvoiceAmount("1000", "JPY"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("10.5", "JPY"));
        assertEquals("1.250", PaymosCatalog.validateInvoiceAmount("1.250", "KWD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("1.2505", "KWD"));
        assertEquals("0.015500", PaymosCatalog.validateInvoiceAmount("0.015500", "XAUT"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("0.0155001", "XAUT"));

        // Exact 13 deposit networks vs 11 withdrawal / Payment Channel networks (NEAR & SUI deposit-only)
        assertEquals(13, PaymosCatalog.INVOICE_DEPOSIT_NETWORKS.size());
        assertEquals(11, PaymosCatalog.WITHDRAWAL_NETWORKS.size());
        assertEquals(11, PaymosCatalog.PAYMENT_CHANNEL_NETWORKS.size());
        assertTrue(PaymosCatalog.isInvoiceDepositNetwork("NEAR"));
        assertTrue(PaymosCatalog.isInvoiceDepositNetwork("SUI"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("NEAR"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("SUI"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("NEAR"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("SUI"));
        assertFalse(PaymosCatalog.isPaymentChannelNetwork("NEAR"));
        assertFalse(PaymosCatalog.isPaymentChannelNetwork("SUI"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.normalizePaymentChannelNetwork("NEAR"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.normalizePaymentChannelNetwork("SUI"));

        // Exact 9 wire InvoiceStatus + monotonic transitions
        assertEquals(9, PaymosCatalog.InvoiceStatus.values().length);
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.AWAITING_CLIENT, PaymosCatalog.InvoiceStatus.AWAITING_PAYMENT));
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.AWAITING_PAYMENT, PaymosCatalog.InvoiceStatus.CONFIRMING));
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.CONFIRMING, PaymosCatalog.InvoiceStatus.PAID));
        assertTrue(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.PAID, PaymosCatalog.InvoiceStatus.PAID));
        assertFalse(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.PAID, PaymosCatalog.InvoiceStatus.CONFIRMING));
        assertFalse(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.EXPIRED, PaymosCatalog.InvoiceStatus.PAID));
        assertFalse(PaymosCatalog.InvoiceStatus.canTransition(
                PaymosCatalog.InvoiceStatus.CONFIRMING, PaymosCatalog.InvoiceStatus.AWAITING_PAYMENT));

        // Exact 18 webhook events + invoice.paid_late invariant
        assertEquals(18, PaymosCatalog.WEBHOOK_EVENTS.size());
        assertEquals(18, PaymosCatalog.WebhookEventType.values().length);
        assertTrue(PaymosCatalog.isValidPaidLateState("expired", 1700000100L));
        assertTrue(PaymosCatalog.isValidPaidLateState("underpaid", 1700000100L));
        assertFalse(PaymosCatalog.isValidPaidLateState("paid", 1700000100L));
        assertFalse(PaymosCatalog.isValidPaidLateState("paid_over", 1700000100L));
        assertFalse(PaymosCatalog.isValidPaidLateState("expired", null));
        assertFalse(PaymosCatalog.isValidPaidLateState("expired", 0L));
    }

    @Test
    void enforcesApiOriginLockAndLoopbackOptIn() {
        assertEquals("https://api.paymos.io", PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io"));
        assertEquals("https://api.paymos.io", PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io/"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://127.0.0.1:8080"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://localhost:8080"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://[::1]:8080"));

        // Explicit boolean allowLoopbackHttp=true permits ONLY canonical IPv4/localhost/IPv6 loopback
        assertEquals("http://127.0.0.1:9090", PaymosCheckoutUrl.validateApiBaseUrl("http://127.0.0.1:9090", true));
        assertEquals("http://localhost:9090", PaymosCheckoutUrl.validateApiBaseUrl("http://localhost:9090/", true));
        assertEquals("http://[::1]:9090", PaymosCheckoutUrl.validateApiBaseUrl("http://[::1]:9090", true));
        assertEquals("http://[::1]", PaymosCheckoutUrl.validateApiBaseUrl("http://[::1]", true));

        // Non-loopback or smuggling hosts always rejected even with allowLoopbackHttp=true
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("http://127.0.0.1.evil.test:8080", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("http://[::2]:8080", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("https://evil.test", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("http://user@127.0.0.1:8080", true));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateApiBaseUrl("http://127.0.0.1:8080/v1", true));
    }

    @Test
    void enforcesHostedCheckoutAllowlistAndInvoiceBinding() {
        assertEquals(
                "https://checkout.paymos.io/invoice/inv_123",
                PaymosCheckoutUrl.validateBoundToInvoice("https://checkout.paymos.io/invoice/inv_123", "inv_123").toASCIIString()
        );
        assertEquals(
                "https://pay.paymos.io/i/inv_123",
                PaymosCheckoutUrl.validateBoundToInvoice("https://pay.paymos.io/i/inv_123", "inv_123").toASCIIString()
        );

        // Unbound invoice mismatch rejected
        assertThrows(IllegalArgumentException.class,
                () -> PaymosCheckoutUrl.validateBoundToInvoice("https://checkout.paymos.io/invoice/inv_other", "inv_123"));

        // Non-allowlisted hosts, ports, queries, fragments, percent-encoding, traversal, schemes rejected
        for (String bad : List.of(
                "https://" + "paymos.io" + "/i/inv_123",
                "https://checkout.paymos.io:443/invoice/inv_123",
                "https://checkout.paymos.io./invoice/inv_123",
                "https://checkout.paymos.io/invoice/inv_123?next=https://evil.test",
                "https://checkout.paymos.io/invoice/inv_123#frag",
                "https://checkout.paymos.io/invoice/inv_%31",
                "http://checkout.paymos.io/invoice/inv_123",
                "javascript:alert(1)"
        )) {
            assertFalse(PaymosCheckoutUrl.isValid(bad), "Expected rejected URL: " + bad);
        }
    }

    @Test
    void enforcesCredentialRolesEnvironmentsAndRouteGuards() {
        String livePayKey = String.join("_", "pk", "live", "demo1");
        String liveSec = String.join("_", "sk", "live", "sec1");
        String testPayKey = String.join("_", "pk", "test", "demo1");
        String testPayoutKey = String.join("_", "rk", "test", "demo1");
        String testSec = String.join("_", "sk", "test", "sec1");

        // Reject rs_* / wgt_* / env mismatch
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair(testPayKey, String.join("_", "rs", "test", "sec1")));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair(String.join("_", "wgt", "pub1"), testSec));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair(livePayKey, testSec));

        // Route guards: pk_* cannot call /v1/balances or /v1/withdrawals; rk_* cannot call /v1/invoices; live cannot call /v1/sandbox/*; /v1/time unsigned
        PaymosRedactor.KeyMetadata livePayMeta = PaymosRedactor.validateCredentialPair(livePayKey, liveSec);
        PaymosRedactor.KeyMetadata testPayMeta = PaymosRedactor.validateCredentialPair(testPayKey, testSec);
        PaymosRedactor.KeyMetadata testPayoutMeta = PaymosRedactor.validateCredentialPair(testPayoutKey, testSec);

        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/time", testPayMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/balances", testPayMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/withdrawals", testPayMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/invoices", testPayoutMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/refunds", testPayoutMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/payment-channels", testPayoutMeta));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.validateRouteForCredential("/v1/sandbox/invoices/inv_1/simulate-payment", livePayMeta));

        PaymosSigner.validateRouteForCredential("/v1/sandbox/invoices/inv_1/simulate-payment", testPayMeta);
        PaymosSigner.validateRouteForCredential("/v1/balances", testPayoutMeta);
    }

    @Test
    void enforcesStrictRfc8259JsonParserLimits() {
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":NaN}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":Infinity}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":-Infinity}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":\"\\uD800\"}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":1,\"a\":2}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"a\":01}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{}\"trailing\""));

        // Depth 32 succeeds; depth 33 fails closed
        String depth32 = "[".repeat(32) + "]".repeat(32);
        String depth33 = "[".repeat(33) + "]".repeat(33);
        assertNotNull(PaymosJson.parse(depth32));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse(depth33));
    }

    @Test
    void pulsarIoServiceDescriptorIsPresentAndCanonical() throws Exception {
        try (InputStream in = PaymosCatalogAndUrlTest.class.getResourceAsStream("/META-INF/services/pulsar-io.yaml")) {
            assertNotNull(in, "META-INF/services/pulsar-io.yaml must be bundled on classpath");
            String yaml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(yaml.contains("name: paymos"));
            assertTrue(yaml.contains("sourceClass: io.paymos.pulsar.PaymosWebhookSource"));
            assertTrue(yaml.contains("sinkClass: io.paymos.pulsar.PaymosInvoiceSink"));
        }
    }
}
