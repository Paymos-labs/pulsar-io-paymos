package io.paymos.pulsar;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.apache.pulsar.functions.api.Record;
import org.apache.pulsar.io.core.Sink;
import org.apache.pulsar.io.core.SinkContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Apache Pulsar IO {@link Sink} consuming JSON command messages from a Pulsar topic and executing
 * canonical HMAC-SHA256 signed Paymos Merchant API v1 requests against {@code https://api.paymos.io}.
 *
 * <p>Supported JSON command actions (aligned 1:1 with {@code Paymos.MerchantApi.Contracts}):
 * <ul>
 *   <li>{@code "create_invoice"} -&gt; {@code POST /v1/invoices} (requires {@code project_id},
 *       {@code amount}, {@code currency}, {@code external_order_id}; optional {@code network},
 *       {@code customer_fee_percent}, {@code client_id}, {@code products})</li>
 *   <li>{@code "cancel_invoice"} -&gt; {@code POST /v1/invoices/{id}/cancel} (requires
 *       {@code invoice_id} and non-empty {@code reason} {@code <= 500} chars)</li>
 *   <li>{@code "create_refund"} -&gt; {@code POST /v1/refunds} (strict allowlist
 *       {@code {action, invoice_id, mode, external_order_id}} only; server calculates amount,
 *       asset, network, and destination)</li>
 *   <li>{@code "create_payment_channel"} -&gt; {@code POST /v1/payment-channels} (strict allowlist
 *       {@code {action, project_id, external_id}} only; response {@code networks[].network}
 *       validated against the 11 Payment Channel networks rejecting {@code NEAR}/{@code SUI},
 *       and {@code networks[].tokens[].symbol} validated against the 5 crypto assets)</li>
 * </ul>
 *
 * <p>Delivery semantics:
 * <ul>
 *   <li>Calls {@link Record#ack()} on success or permanent 4xx/validation failure (after invoking
 *       the optional dead-letter/callback hook with redacted diagnostics) so poison pills never
 *       wedge Pulsar subscriptions.</li>
 *   <li>Calls {@link Record#fail()} on transient HTTP 429, 5xx, or network/timeout failures so
 *       Apache Pulsar retries delivery cleanly.</li>
 * </ul>
 */
public final class PaymosInvoiceSink implements Sink<String> {

    private static final Logger LOG = LoggerFactory.getLogger(PaymosInvoiceSink.class);

    public static final String ACTION_CREATE_INVOICE = "create_invoice";
    public static final String ACTION_CANCEL_INVOICE = "cancel_invoice";
    public static final String ACTION_CREATE_REFUND = "create_refund";
    public static final String ACTION_CREATE_PAYMENT_CHANNEL = "create_payment_channel";

    private static final Set<String> ALLOWED_CREATE_INVOICE_FIELDS = Set.of(
            "action", "project_id", "amount", "currency", "external_order_id",
            "network", "customer_fee_percent", "client_id", "products"
    );

    private static final Set<String> ALLOWED_CANCEL_INVOICE_FIELDS = Set.of(
            "action", "invoice_id", "reason"
    );

    private static final Set<String> ALLOWED_REFUND_FIELDS = Set.of(
            "action", "invoice_id", "mode", "external_order_id"
    );

    private static final Set<String> ALLOWED_PAYMENT_CHANNEL_FIELDS = Set.of(
            "action", "project_id", "external_id"
    );

    private static final Set<String> ALLOWED_PRODUCT_FIELDS = Set.of(
            "title", "description", "quantity", "unit_amount"
    );

    private static final int MAX_INTEGER_DIGITS = 20;

    /** Callback hook invoked on command success or permanent/transient failure for dead-lettering or metrics. */
    public interface SinkEventListener {
        default void onSuccess(Record<String> record, String action, String resourceId, String checkoutUrl) {
        }

        default void onFailure(Record<String> record, SinkFailure failure) {
        }
    }

    /** Redacted immutable failure report delivered to {@link SinkEventListener#onFailure}. */
    public record SinkFailure(
            String action,
            boolean transientError,
            int statusCode,
            String safeMessage
    ) {
    }

    private final Object lifecycleLock = new Object();
    private final PaymosApiClient injectedClient;
    private final SinkEventListener listener;

    private volatile PaymosInvoiceSinkConfig config;
    private volatile SinkContext sinkContext;
    private volatile PaymosApiClient apiClient;
    private volatile boolean ownsApiClient;
    private volatile String[] activeSecrets;

    /** Default no-arg constructor required by the Apache Pulsar IO runtime. */
    public PaymosInvoiceSink() {
        this(null, null);
    }

    /** Constructor accepting an optional dead-letter / observability listener. */
    public PaymosInvoiceSink(SinkEventListener listener) {
        this(null, listener);
    }

    /** Package-private constructor allowing custom client &amp; listener injection in unit tests. */
    PaymosInvoiceSink(PaymosApiClient customClient, SinkEventListener listener) {
        this.injectedClient = customClient;
        this.listener = listener;
    }

    @Override
    public void open(Map<String, Object> rawConfig, SinkContext context) throws Exception {
        synchronized (lifecycleLock) {
            if (this.apiClient != null) {
                throw new IllegalStateException("PaymosInvoiceSink is already open.");
            }
            PaymosInvoiceSinkConfig cfg = PaymosInvoiceSinkConfig.load(rawConfig, context);
            String[] secrets = new String[]{cfg.apiSecret(), cfg.apiKey()};
            boolean createdClient = injectedClient == null;
            PaymosApiClient client = createdClient
                    ? new PaymosApiClient(
                            cfg.apiBaseUrl(),
                            cfg.allowLoopbackHttp(),
                            cfg.apiKey(),
                            cfg.apiSecret(),
                            cfg.httpTimeout(),
                            cfg.httpMaxRetries()
                    )
                    : injectedClient;

            if (cfg.verifyServerTimeOnStart()) {
                try {
                    PaymosApiClient.ServerTimeResult time = client.fetchServerTime();
                    LOG.info(
                            "Paymos /v1/time verified: server_time={}, skew={}s",
                            time.serverTimeSeconds(),
                            time.skewSeconds()
                    );
                } catch (PaymosApiClient.PaymosApiException apiErr) {
                    if (createdClient) {
                        client.close();
                    }
                    throw new IllegalStateException(
                            PaymosRedactor.redactAndTruncate(
                                    "Startup /v1/time verification failed: " + apiErr.getMessage(),
                                    300,
                                    secrets
                            )
                    );
                }
            }

            this.config = cfg;
            this.sinkContext = context;
            this.activeSecrets = secrets;
            this.apiClient = client;
            this.ownsApiClient = createdClient;

            LOG.info(
                    "Paymos Pulsar IO invoice sink opened (key={}, environment={}, origin={})",
                    cfg.keyMetadata().maskedKey(),
                    cfg.keyMetadata().environment().displayName(),
                    client.baseUrl()
            );
        }
    }

    @Override
    public void write(Record<String> record) {
        if (record == null) {
            return;
        }
        PaymosApiClient localClient = this.apiClient;
        PaymosInvoiceSinkConfig localConfig = this.config;
        String[] localSecrets = this.activeSecrets;
        if (localClient == null || localConfig == null) {
            record.fail();
            throw new IllegalStateException("PaymosInvoiceSink has not been opened.");
        }

        String action = null;
        try {
            String rawPayload = record.getValue();
            if (rawPayload == null || rawPayload.isBlank()) {
                throw new PermanentValidationException("Sink record value must be a non-empty JSON object string.");
            }
            final Map<String, Object> fields;
            try {
                fields = PaymosJson.parseObject(rawPayload);
            } catch (PaymosJson.JsonException ex) {
                throw new PermanentValidationException("Sink record value is not a valid strict RFC 8259 JSON object.");
            }

            String rawAction = readOptionalString(fields, "action");
            if (rawAction == null || rawAction.isBlank()) {
                throw new PermanentValidationException(
                        "Sink command is missing required 'action' field (create_invoice, cancel_invoice, create_refund, or create_payment_channel).");
            }
            action = rawAction.trim().toLowerCase(Locale.ROOT);

            switch (action) {
                case ACTION_CREATE_INVOICE -> handleCreateInvoice(record, fields, localClient, localConfig, localSecrets);
                case ACTION_CANCEL_INVOICE -> handleCancelInvoice(record, fields, localClient, localConfig, localSecrets);
                case ACTION_CREATE_REFUND -> handleCreateRefund(record, fields, localClient, localSecrets);
                case ACTION_CREATE_PAYMENT_CHANNEL -> handleCreatePaymentChannel(record, fields, localClient, localConfig, localSecrets);
                default -> throw new PermanentValidationException(
                        "Unsupported Paymos sink action; expected create_invoice, cancel_invoice, create_refund, or create_payment_channel.");
            }

            recordMetricSafe("paymos_sink_success_total", 1.0);
            record.ack();
        } catch (PaymosApiClient.PaymosApiException apiErr) {
            String safeMessage = PaymosRedactor.redactAndTruncate(apiErr.getMessage(), 320, localSecrets);
            boolean transientErr = apiErr.isRetriable();
            notifyFailure(record, new SinkFailure(action, transientErr, apiErr.statusCode(), safeMessage), localSecrets);
            if (transientErr) {
                recordMetricSafe("paymos_sink_transient_failure_total", 1.0);
                LOG.warn("Transient Paymos API failure for action={} status={}; failing Pulsar record for retry: {}",
                        safeAction(action, localSecrets), apiErr.statusCode(), safeMessage);
                record.fail();
            } else {
                recordMetricSafe("paymos_sink_permanent_failure_total", 1.0);
                LOG.warn("Permanent Paymos API failure for action={} status={}; acknowledging after dead-letter hook: {}",
                        safeAction(action, localSecrets), apiErr.statusCode(), safeMessage);
                record.ack();
            }
        } catch (PermanentValidationException | IllegalArgumentException validationErr) {
            String safeMessage = PaymosRedactor.redactAndTruncate(validationErr.getMessage(), 320, localSecrets);
            notifyFailure(record, new SinkFailure(action, false, 400, safeMessage), localSecrets);
            recordMetricSafe("paymos_sink_permanent_failure_total", 1.0);
            LOG.warn("Permanent Paymos command validation error for action={}; acknowledging after dead-letter hook: {}",
                    safeAction(action, localSecrets), safeMessage);
            record.ack();
        } catch (RuntimeException unexpectedEx) {
            // H-7: Never drop record.fail() on unexpected runtime exceptions; redact before logging/notifying.
            String safeMessage = PaymosRedactor.redactAndTruncate(
                    "Unexpected sink runtime error: " + unexpectedEx.getClass().getSimpleName()
                            + (unexpectedEx.getMessage() == null ? "" : ": " + unexpectedEx.getMessage()),
                    320,
                    localSecrets
            );
            notifyFailure(record, new SinkFailure(action, true, 0, safeMessage), localSecrets);
            recordMetricSafe("paymos_sink_transient_failure_total", 1.0);
            LOG.warn("Unexpected runtime error for action={}; failing Pulsar record for retry: {}",
                    safeAction(action, localSecrets), safeMessage);
            record.fail();
        }
    }

    @Override
    public void close() {
        synchronized (lifecycleLock) {
            PaymosApiClient localClient = this.apiClient;
            boolean shouldClose = this.ownsApiClient;
            this.apiClient = null;
            this.ownsApiClient = false;
            this.config = null;
            this.sinkContext = null;
            this.activeSecrets = null;
            if (shouldClose && localClient != null) {
                localClient.close();
            }
            LOG.info("Paymos Pulsar IO invoice sink closed.");
        }
    }

    private void handleCreateInvoice(
            Record<String> record,
            Map<String, Object> fields,
            PaymosApiClient localClient,
            PaymosInvoiceSinkConfig localConfig,
            String[] localSecrets
    ) {
        enforceAllowedFields(fields, ALLOWED_CREATE_INVOICE_FIELDS, ACTION_CREATE_INVOICE);

        String projectId = readOptionalString(fields, "project_id");
        if (projectId == null) {
            projectId = localConfig.defaultProjectId();
        }
        if (projectId == null || projectId.isBlank()) {
            throw new PermanentValidationException(
                    "create_invoice requires 'project_id' (in command JSON or defaultProjectId config).");
        }

        String amount = readDecimalString(fields, "amount", false);
        String currency = readOptionalString(fields, "currency");
        String externalOrderId = readOptionalString(fields, "external_order_id");
        if (externalOrderId == null || externalOrderId.isBlank()) {
            throw new PermanentValidationException(
                    "create_invoice requires 'external_order_id' (1..128 chars, must not start with wgt_).");
        }

        String network = readOptionalString(fields, "network");
        Integer customerFeePercent = readOptionalInt(fields, "customer_fee_percent");
        String clientId = readOptionalString(fields, "client_id");
        List<PaymosApiClient.ProductLineItem> products = readOptionalProducts(fields);

        PaymosApiClient.CreateInvoiceRequest req = new PaymosApiClient.CreateInvoiceRequest(
                projectId,
                amount,
                currency,
                externalOrderId,
                network,
                customerFeePercent,
                clientId,
                products
        );
        PaymosApiClient.InvoiceResponse resp = localClient.createInvoice(req);
        LOG.info(
                "Created Paymos invoice id={} status={} checkout_url={}",
                PaymosRedactor.sanitizeForDisplay(resp.invoiceId(), localSecrets),
                PaymosRedactor.sanitizeForDisplay(resp.status(), localSecrets),
                resp.checkoutUrl() != null
                        ? PaymosRedactor.sanitizeForDisplay(resp.checkoutUrl(), localSecrets)
                        : "(none)"
        );
        notifySuccess(record, ACTION_CREATE_INVOICE, resp.invoiceId(), resp.checkoutUrl(), localSecrets);
    }

    private void handleCancelInvoice(
            Record<String> record,
            Map<String, Object> fields,
            PaymosApiClient localClient,
            PaymosInvoiceSinkConfig localConfig,
            String[] localSecrets
    ) {
        enforceAllowedFields(fields, ALLOWED_CANCEL_INVOICE_FIELDS, ACTION_CANCEL_INVOICE);

        String invoiceId = readOptionalString(fields, "invoice_id");
        if (invoiceId == null || invoiceId.isBlank()) {
            throw new PermanentValidationException("cancel_invoice requires a prefixed 'invoice_id' (inv_*).");
        }
        String reason = readOptionalString(fields, "reason");
        if (reason == null) {
            reason = localConfig.defaultCancelReason();
        }
        if (reason == null || reason.isBlank()) {
            throw new PermanentValidationException(
                    "cancel_invoice requires a non-empty 'reason' (1..500 characters, in command JSON or defaultCancelReason config).");
        }
        PaymosApiClient.InvoiceResponse resp = localClient.cancelInvoice(invoiceId, reason);
        LOG.info(
                "Cancelled Paymos invoice id={} status={}",
                PaymosRedactor.sanitizeForDisplay(resp.invoiceId(), localSecrets),
                PaymosRedactor.sanitizeForDisplay(resp.status(), localSecrets)
        );
        notifySuccess(record, ACTION_CANCEL_INVOICE, resp.invoiceId(), null, localSecrets);
    }

    private void handleCreateRefund(
            Record<String> record,
            Map<String, Object> fields,
            PaymosApiClient localClient,
            String[] localSecrets
    ) {
        // M-4: Strictly allowlist create_refund fields even when extra/alias keys have null values.
        enforceAllowedFields(fields, ALLOWED_REFUND_FIELDS, ACTION_CREATE_REFUND);

        String invoiceId = readOptionalString(fields, "invoice_id");
        String mode = readOptionalString(fields, "mode");
        String externalOrderId = readOptionalString(fields, "external_order_id");

        PaymosApiClient.CreateRefundRequest req =
                new PaymosApiClient.CreateRefundRequest(invoiceId, mode, externalOrderId);
        PaymosApiClient.RefundResponse resp = localClient.createRefund(req);
        LOG.info(
                "Created Paymos refund withdrawal_id={} invoice_id={} mode={} status={}",
                PaymosRedactor.sanitizeForDisplay(resp.withdrawalId(), localSecrets),
                PaymosRedactor.sanitizeForDisplay(resp.invoiceId(), localSecrets),
                PaymosRedactor.sanitizeForDisplay(resp.mode(), localSecrets),
                PaymosRedactor.sanitizeForDisplay(resp.status(), localSecrets)
        );
        notifySuccess(record, ACTION_CREATE_REFUND, resp.withdrawalId(), null, localSecrets);
    }

    private void handleCreatePaymentChannel(
            Record<String> record,
            Map<String, Object> fields,
            PaymosApiClient localClient,
            PaymosInvoiceSinkConfig localConfig,
            String[] localSecrets
    ) {
        enforceAllowedFields(fields, ALLOWED_PAYMENT_CHANNEL_FIELDS, ACTION_CREATE_PAYMENT_CHANNEL);

        String projectId = readOptionalString(fields, "project_id");
        if (projectId == null) {
            projectId = localConfig.defaultProjectId();
        }
        if (projectId == null || projectId.isBlank()) {
            throw new PermanentValidationException(
                    "create_payment_channel requires 'project_id' (in command JSON or defaultProjectId config).");
        }
        String externalId = readOptionalString(fields, "external_id");
        if (externalId == null || externalId.isBlank()) {
            throw new PermanentValidationException(
                    "create_payment_channel requires 'external_id' (1..128 chars).");
        }

        PaymosApiClient.CreatePaymentChannelRequest req =
                new PaymosApiClient.CreatePaymentChannelRequest(projectId, externalId);
        PaymosApiClient.PaymentChannelResponse resp = localClient.createPaymentChannel(req);
        LOG.info(
                "Created Paymos Payment Channel id={} status={} networks={}",
                PaymosRedactor.sanitizeForDisplay(resp.channelId(), localSecrets),
                PaymosRedactor.sanitizeForDisplay(resp.status(), localSecrets),
                resp.networks().size()
        );
        notifySuccess(record, ACTION_CREATE_PAYMENT_CHANNEL, resp.channelId(), null, localSecrets);
    }

    private static void enforceAllowedFields(Map<String, Object> fields, Set<String> allowed, String action) {
        for (String key : fields.keySet()) {
            if (!allowed.contains(key)) {
                throw new PermanentValidationException(
                        action + " rejects unsupported field '" + key + "'; allowed fields are " + allowed + ".");
            }
        }
    }

    private void notifySuccess(
            Record<String> record,
            String action,
            String resourceId,
            String checkoutUrl,
            String[] localSecrets
    ) {
        if (listener != null) {
            try {
                listener.onSuccess(record, action, resourceId, checkoutUrl);
            } catch (RuntimeException ex) {
                LOG.warn("Paymos sink onSuccess listener threw an exception (ignored to preserve ack): {}",
                        PaymosRedactor.redactAndTruncate(ex.getMessage(), 200, localSecrets));
            }
        }
    }

    private void notifyFailure(Record<String> record, SinkFailure failure, String[] localSecrets) {
        if (listener != null) {
            try {
                listener.onFailure(record, failure);
            } catch (RuntimeException ex) {
                LOG.warn("Paymos sink onFailure listener threw an exception (ignored to preserve ack/fail): {}",
                        PaymosRedactor.redactAndTruncate(ex.getMessage(), 200, localSecrets));
            }
        }
    }

    private void recordMetricSafe(String name, double value) {
        SinkContext ctx = this.sinkContext;
        if (ctx != null) {
            try {
                ctx.recordMetric(name, value);
            } catch (RuntimeException ignored) {
                // Optional in tests
            }
        }
    }

    private static String safeAction(String action, String[] secrets) {
        return action == null ? "(unknown)" : PaymosRedactor.redactAndTruncate(action, 48, secrets);
    }

    private static List<PaymosApiClient.ProductLineItem> readOptionalProducts(Map<String, Object> fields) {
        Object raw = fields.get("products");
        if (raw == null) {
            return null;
        }
        if (!(raw instanceof List<?> list)) {
            throw new PermanentValidationException("Field 'products' must be a list of product line items.");
        }
        if (list.isEmpty() || list.size() > PaymosApiClient.MAX_PRODUCT_ITEMS) {
            throw new PermanentValidationException(
                    "Field 'products' must contain between 1 and " + PaymosApiClient.MAX_PRODUCT_ITEMS + " items.");
        }
        List<PaymosApiClient.ProductLineItem> items = new ArrayList<>(list.size());
        for (Object elem : list) {
            if (!(elem instanceof Map<?, ?> rawMap)) {
                throw new PermanentValidationException("Each product entry must be a JSON object.");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> itemMap = (Map<String, Object>) rawMap;
            enforceAllowedFields(itemMap, ALLOWED_PRODUCT_FIELDS, "products[]");
            String title = readOptionalString(itemMap, "title");
            String desc = readOptionalString(itemMap, "description");
            Integer qty = readOptionalInt(itemMap, "quantity");
            if (qty == null) {
                throw new PermanentValidationException("Each product item requires an integer 'quantity' >= 1.");
            }
            String unitAmount = readDecimalString(itemMap, "unit_amount", true);
            items.add(new PaymosApiClient.ProductLineItem(title, desc, qty, unitAmount));
        }
        return items;
    }

    private static String readOptionalString(Map<String, Object> fields, String key) {
        Object v = fields.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof String s) {
            if (PaymosRedactor.containsControlChar(s) || PaymosRedactor.containsUnpairedSurrogate(s)) {
                throw new PermanentValidationException(
                        "Field '" + key + "' must not contain control characters or unpaired surrogates.");
            }
            return s.isBlank() ? null : s;
        }
        throw new PermanentValidationException("Field '" + key + "' must be a string.");
    }

    private static Integer readOptionalInt(Map<String, Object> fields, String key) {
        Object v = fields.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof Integer i) {
            return i;
        }
        if (v instanceof Long l) {
            if (l < Integer.MIN_VALUE || l > Integer.MAX_VALUE) {
                throw new PermanentValidationException("Field '" + key + "' is out of integer range.");
            }
            return l.intValue();
        }
        throw new PermanentValidationException("Field '" + key + "' must be an integer.");
    }

    /**
     * Reads a financial decimal field strictly as a canonical decimal string or exact integer token.
     * Rejects JSON floating-point / scientific-notation numbers ({@code 49.50}, {@code 1e2},
     * {@code 10.0}) to prevent IEEE-754 precision corruption (M-2).
     */
    static String readDecimalString(Map<String, Object> fields, String key, boolean allowZero) {
        Object v = fields.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof String s) {
            if (PaymosRedactor.containsControlChar(s) || PaymosRedactor.containsUnpairedSurrogate(s)) {
                throw new PermanentValidationException(
                        "Field '" + key + "' must not contain control characters or unpaired surrogates.");
            }
            return s;
        }
        if (v instanceof Integer || v instanceof Long) {
            long lv = ((Number) v).longValue();
            if (allowZero ? (lv < 0L) : (lv <= 0L)) {
                throw new PermanentValidationException(
                        "Field '" + key + "' must be " + (allowZero ? "non-negative." : "positive."));
            }
            String plain = Long.toString(lv);
            if (plain.length() > MAX_INTEGER_DIGITS) {
                throw new PermanentValidationException(
                        "Field '" + key + "' exceeds canonical decimal precision limits.");
            }
            return plain;
        }
        throw new PermanentValidationException(
                "Field '" + key + "' must be a canonical decimal string or exact integer (JSON floats/exponents are rejected).");
    }

    private static final class PermanentValidationException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        PermanentValidationException(String message) {
            super(message);
        }
    }
}
