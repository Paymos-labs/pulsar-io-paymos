package io.paymos.pulsar;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Flow;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

/**
 * Hardened JDK 17 {@link HttpClient} for Paymos Merchant API v1 targeting strictly
 * {@code https://api.paymos.io} (with explicit {@code boolean allowLoopbackHttp} opt-in for
 * canonical loopback origins {@code http://127.0.0.1[:port]}, {@code http://localhost[:port]},
 * and {@code http://[::1][:port]}).
 *
 * <p>Enforces {@link HttpClient.Redirect#NEVER}, TLS 1.2+ with HTTPS hostname verification,
 * bounded {@code <= 1 MiB} streaming response body reads, strict {@code is_test == isSandbox}
 * response environment binding, Hosted Checkout URL binding to {@code invoice_id}, Payment vs
 * Payout key role enforcement, and server-calculated refund payloads.
 */
public final class PaymosApiClient implements AutoCloseable {

    public static final String TIME_PATH = "/v1/time";
    public static final String INVOICES_PATH = "/v1/invoices";
    public static final String REFUNDS_PATH = "/v1/refunds";
    public static final String PAYMENT_CHANNELS_PATH = "/v1/payment-channels";
    public static final String BALANCES_PATH = "/v1/balances";

    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration MAX_TIMEOUT = Duration.ofSeconds(60);
    public static final int DEFAULT_MAX_RETRIES = 2;
    public static final long DEFAULT_BASE_DELAY_MS = 150L;
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
    public static final long MIN_SERVER_TIME_SECONDS = 1_577_836_800L;
    public static final long MAX_SERVER_TIME_SECONDS = 4_102_444_800L;

    public static final int MAX_PRODUCT_ITEMS = 50;
    public static final int MAX_CLIENT_ID_LENGTH = 200;
    public static final int MAX_CANCEL_REASON_LENGTH = 500;

    private static final long MAX_RETRY_AFTER_MS = 5_000L;
    private static final Pattern NON_NEGATIVE_DECIMAL_PATTERN =
            Pattern.compile("\\A(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?\\z");

    private final String baseUrl;
    private final String apiKey;
    private final String apiSecret;
    private final PaymosRedactor.KeyMetadata keyMetadata;
    private final Duration timeout;
    private final int maxRetries;
    private final long baseDelayMs;
    private final int maxResponseBytes;
    private final Clock clock;
    private final HttpClient httpClient;
    private final boolean ownsHttpClient;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    /** Optional checkout line item for {@code POST /v1/invoices} ({@code products}, 1..50 items). */
    public record ProductLineItem(
            String title,
            String description,
            int quantity,
            String unitAmount
    ) {
        public ProductLineItem {
            if (title == null
                    || PaymosRedactor.containsControlChar(title)
                    || PaymosRedactor.containsUnpairedSurrogate(title)) {
                throw new IllegalArgumentException(
                        "Product title is required without control chars or lone surrogates.");
            }
            title = title.trim();
            if (title.isEmpty() || title.codePointCount(0, title.length()) > 200) {
                throw new IllegalArgumentException("Product title must be 1..200 Unicode scalar values.");
            }
            if (PaymosRedactor.containsAnchoredSecretPrefix(title)) {
                throw new IllegalArgumentException("Product title must not contain Paymos credential prefixes.");
            }
            if (description != null) {
                if (PaymosRedactor.containsControlChar(description)
                        || PaymosRedactor.containsUnpairedSurrogate(description)) {
                    throw new IllegalArgumentException(
                            "Product description must not contain control chars or lone surrogates.");
                }
                String trimmedDesc = description.trim();
                if (trimmedDesc.isEmpty()) {
                    description = null;
                } else {
                    if (trimmedDesc.codePointCount(0, trimmedDesc.length()) > 2000) {
                        throw new IllegalArgumentException(
                                "Product description must be at most 2000 Unicode scalar values.");
                    }
                    if (PaymosRedactor.containsAnchoredSecretPrefix(trimmedDesc)) {
                        throw new IllegalArgumentException(
                                "Product description must not contain Paymos credential prefixes.");
                    }
                    description = trimmedDesc;
                }
            }
            if (quantity < 1) {
                throw new IllegalArgumentException("Product quantity must be an integer >= 1.");
            }
            if (unitAmount == null
                    || PaymosRedactor.containsControlChar(unitAmount)
                    || PaymosRedactor.containsUnpairedSurrogate(unitAmount)) {
                throw new IllegalArgumentException("Product unit_amount is required.");
            }
            unitAmount = unitAmount.trim();
            if (!NON_NEGATIVE_DECIMAL_PATTERN.matcher(unitAmount).matches()) {
                throw new IllegalArgumentException(
                        "Product unit_amount must be a canonical non-negative decimal string.");
            }
            if (new BigDecimal(unitAmount).signum() < 0) {
                throw new IllegalArgumentException("Product unit_amount must be non-negative.");
            }
        }
    }

    /** Canonical wire request payload for {@code POST /v1/invoices}. */
    public record CreateInvoiceRequest(
            String projectId,
            String amount,
            String currency,
            String externalOrderId,
            String network,
            Integer customerFeePercent,
            String clientId,
            List<ProductLineItem> products
    ) {
        public CreateInvoiceRequest {
            projectId = PaymosCheckoutUrl.validateProjectId(projectId);
            currency = PaymosCatalog.normalizeCurrency(currency);
            amount = PaymosCatalog.validateInvoiceAmount(amount, currency);
            externalOrderId = PaymosCheckoutUrl.validateExternalOrderId(externalOrderId);

            if (network != null) {
                if (PaymosRedactor.containsControlChar(network)
                        || PaymosRedactor.containsUnpairedSurrogate(network)) {
                    throw new IllegalArgumentException(
                            "network must not contain control characters or unpaired surrogates.");
                }
                if (network.isBlank()) {
                    network = null;
                } else {
                    if (!PaymosCatalog.isInvoiceDepositNetwork(network)) {
                        throw new IllegalArgumentException("Unsupported Paymos invoice deposit network.");
                    }
                    if (PaymosCatalog.isFiatCurrency(currency)) {
                        throw new IllegalArgumentException(
                                "network cannot be specified for fiat currency invoices; only crypto invoices can lock a network.");
                    }
                    network = network.trim().toUpperCase(Locale.ROOT);
                }
            }

            if (customerFeePercent != null && (customerFeePercent < 0 || customerFeePercent > 100)) {
                throw new IllegalArgumentException("customer_fee_percent must be between 0 and 100.");
            }

            clientId = validateOptionalClientId(clientId);

            if (products != null) {
                if (products.isEmpty() || products.size() > MAX_PRODUCT_ITEMS) {
                    throw new IllegalArgumentException(
                            "products, when provided, must contain between 1 and " + MAX_PRODUCT_ITEMS + " items.");
                }
                for (ProductLineItem item : products) {
                    if (item == null) {
                        throw new IllegalArgumentException("products entries must not be null.");
                    }
                }
                products = List.copyOf(products);
            }
        }
    }

    /**
     * Canonical wire request payload for {@code POST /v1/refunds}.
     * Paymos calculates refund amount, currency, network, and destination address server-side from
     * the original invoice; ONLY {@code invoice_id}, {@code mode}, and {@code external_order_id}
     * are serialized on the wire.
     */
    public record CreateRefundRequest(
            String invoiceId,
            String mode,
            String externalOrderId
    ) {
        public CreateRefundRequest {
            invoiceId = PaymosCheckoutUrl.validateInvoiceId(invoiceId);
            mode = PaymosCatalog.normalizeRefundMode(mode);
            externalOrderId = PaymosCheckoutUrl.validateRefundExternalOrderId(externalOrderId);
        }
    }

    /**
     * Canonical wire request payload for {@code POST /v1/payment-channels}.
     * Matches {@code Paymos.MerchantApi.Contracts.CreatePaymentChannelRequest}: ONLY
     * {@code project_id} ({@code prj_*}) and required {@code external_id} (1..128 chars) are sent
     * on the wire; Paymos provisions per-network addresses asynchronously across the project's
     * enabled Payment Channel networks.
     */
    public record CreatePaymentChannelRequest(
            String projectId,
            String externalId
    ) {
        public CreatePaymentChannelRequest {
            projectId = PaymosCheckoutUrl.validateProjectId(projectId);
            externalId = PaymosCheckoutUrl.validateExternalOrderId(externalId);
        }
    }

    /** Validated response from {@code POST /v1/invoices}, {@code GET /v1/invoices/{id}}, or cancel. */
    public record InvoiceResponse(
            String invoiceId,
            String status,
            String checkoutUrl,
            Boolean isTest,
            Map<String, Object> raw
    ) {
    }

    /** Validated response from {@code POST /v1/refunds}. */
    public record RefundResponse(
            String withdrawalId,
            String invoiceId,
            String mode,
            String status,
            Map<String, Object> raw
    ) {
    }

    /** Validated accepted token entry inside {@link PaymentChannelNetwork}. */
    public record PaymentChannelToken(
            String symbol,
            String minimumDeposit
    ) {
    }

    /** Validated per-network entry inside {@link PaymentChannelResponse}. */
    public record PaymentChannelNetwork(
            String network,
            String status,
            String address,
            List<PaymentChannelToken> tokens
    ) {
        public PaymentChannelNetwork {
            tokens = tokens == null ? List.of() : List.copyOf(tokens);
        }
    }

    /**
     * Validated response from {@code POST /v1/payment-channels} matching
     * {@code PaymentChannelWireContract} ({@code networks: [{ network, status, address, tokens: [{ symbol, minimum_deposit }] }]}).
     */
    public record PaymentChannelResponse(
            String channelId,
            String projectId,
            String externalId,
            String status,
            Boolean isTest,
            List<PaymentChannelNetwork> networks,
            Map<String, Object> raw
    ) {
        public PaymentChannelResponse {
            networks = networks == null ? List.of() : List.copyOf(networks);
        }
    }

    /** Validated response from unsigned {@code GET /v1/time}. */
    public record ServerTimeResult(long serverTimeSeconds, long localTimeSeconds, long skewSeconds) {
    }

    /** Exception raised on Paymos Merchant API transport, protocol, HTTP error, or validation failure. */
    public static final class PaymosApiException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        private final int statusCode;
        private final boolean retriable;
        private final transient PaymosProblemDetails problemDetails;

        public PaymosApiException(
                String message,
                int statusCode,
                boolean retriable,
                PaymosProblemDetails problemDetails
        ) {
            super(Objects.requireNonNull(message, "message"));
            this.statusCode = statusCode;
            this.retriable = retriable;
            this.problemDetails = problemDetails;
        }

        public int statusCode() {
            return statusCode;
        }

        public boolean isRetriable() {
            return retriable;
        }

        public PaymosProblemDetails problemDetails() {
            return problemDetails;
        }
    }

    private record ClientLease(HttpClient client, boolean pooled) {
    }

    private static final class SharedHttpClientPool {
        private static final AtomicInteger THREAD_COUNTER = new AtomicInteger(1);
        private static final int MAX_CACHED_CLIENTS = 16;
        private static final int MAX_HTTP_THREADS = 16;
        private static final ConcurrentHashMap<Duration, HttpClient> BY_CONNECT_TIMEOUT = new ConcurrentHashMap<>();
        private static final ExecutorService SHARED_DAEMON_EXECUTOR = createBoundedDaemonExecutor();

        private static ExecutorService createBoundedDaemonExecutor() {
            ThreadPoolExecutor exec = new ThreadPoolExecutor(
                    MAX_HTTP_THREADS,
                    MAX_HTTP_THREADS,
                    60L,
                    TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(256),
                    runnable -> {
                        Thread t = new Thread(runnable, "paymos-pulsar-http-" + THREAD_COUNTER.getAndIncrement());
                        t.setDaemon(true);
                        t.setContextClassLoader(ClassLoader.getSystemClassLoader());
                        return t;
                    },
                    new ThreadPoolExecutor.CallerRunsPolicy()
            );
            exec.allowCoreThreadTimeOut(true);
            return exec;
        }

        static ClientLease acquire(Duration connectTimeout) {
            HttpClient existing = BY_CONNECT_TIMEOUT.get(connectTimeout);
            if (existing != null) {
                return new ClientLease(existing, true);
            }
            if (BY_CONNECT_TIMEOUT.size() >= MAX_CACHED_CLIENTS) {
                // Overflow client is owned by the PaymosApiClient instance and closed in close().
                return new ClientLease(createHardenedClient(connectTimeout), false);
            }
            HttpClient cached = BY_CONNECT_TIMEOUT.computeIfAbsent(
                    connectTimeout, SharedHttpClientPool::createHardenedClient);
            return new ClientLease(cached, true);
        }

        private static HttpClient createHardenedClient(Duration connectTimeout) {
            ClassLoader previousCl = Thread.currentThread().getContextClassLoader();
            ClassLoader systemCl = ClassLoader.getSystemClassLoader();
            SSLParameters sslParameters = new SSLParameters();
            sslParameters.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
            sslParameters.setEndpointIdentificationAlgorithm("HTTPS");
            try {
                Thread.currentThread().setContextClassLoader(systemCl);
                return HttpClient.newBuilder()
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .connectTimeout(connectTimeout)
                        .sslParameters(sslParameters)
                        .executor(SHARED_DAEMON_EXECUTOR)
                        .build();
            } finally {
                Thread.currentThread().setContextClassLoader(previousCl);
            }
        }
    }

    /** Creates a production client strictly locked to {@code https://api.paymos.io}. */
    public PaymosApiClient(String apiKey, String apiSecret, Duration timeout, int maxRetries) {
        this(
                PaymosCatalog.API_BASE_URL,
                false,
                apiKey,
                apiSecret,
                timeout,
                maxRetries,
                DEFAULT_BASE_DELAY_MS,
                DEFAULT_MAX_RESPONSE_BYTES,
                Clock.systemUTC(),
                SharedHttpClientPool.acquire(validateTimeout(timeout))
        );
    }

    /**
     * Creates a client with explicit {@code baseUrl} and strict {@code allowLoopbackHttp} opt-in
     * (permits ONLY {@code https://api.paymos.io}, or canonical loopback HTTP when opt-in is {@code true}).
     */
    public PaymosApiClient(
            String baseUrl,
            boolean allowLoopbackHttp,
            String apiKey,
            String apiSecret,
            Duration timeout,
            int maxRetries
    ) {
        this(
                baseUrl,
                allowLoopbackHttp,
                apiKey,
                apiSecret,
                timeout,
                maxRetries,
                DEFAULT_BASE_DELAY_MS,
                DEFAULT_MAX_RESPONSE_BYTES,
                Clock.systemUTC(),
                SharedHttpClientPool.acquire(validateTimeout(timeout))
        );
    }

    /** Package-private full constructor for deterministic clock/backoff/byte-cap testing. */
    PaymosApiClient(
            String baseUrl,
            boolean allowLoopbackHttp,
            String apiKey,
            String apiSecret,
            Duration timeout,
            int maxRetries,
            long baseDelayMs,
            int maxResponseBytes,
            Clock clock,
            HttpClient httpClient
    ) {
        this(
                baseUrl,
                allowLoopbackHttp,
                apiKey,
                apiSecret,
                timeout,
                maxRetries,
                baseDelayMs,
                maxResponseBytes,
                clock,
                new ClientLease(Objects.requireNonNull(httpClient, "httpClient"), true)
        );
    }

    private PaymosApiClient(
            String baseUrl,
            boolean allowLoopbackHttp,
            String apiKey,
            String apiSecret,
            Duration timeout,
            int maxRetries,
            long baseDelayMs,
            int maxResponseBytes,
            Clock clock,
            ClientLease lease
    ) {
        this.baseUrl = PaymosCheckoutUrl.validateApiBaseUrl(baseUrl, allowLoopbackHttp);
        this.keyMetadata = PaymosRedactor.validateCredentialPair(apiKey, apiSecret);
        this.apiKey = apiKey;
        this.apiSecret = apiSecret;
        this.timeout = validateTimeout(timeout);
        if (maxRetries < 0 || maxRetries > 5) {
            throw new IllegalArgumentException("maxRetries must be between 0 and 5.");
        }
        if (baseDelayMs < 0L || baseDelayMs > 5_000L) {
            throw new IllegalArgumentException("baseDelayMs must be between 0 and 5000.");
        }
        if (maxResponseBytes < 64 || maxResponseBytes > DEFAULT_MAX_RESPONSE_BYTES) {
            throw new IllegalArgumentException("maxResponseBytes must be between 64 and 1048576.");
        }
        this.maxRetries = maxRetries;
        this.baseDelayMs = baseDelayMs;
        this.maxResponseBytes = maxResponseBytes;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.httpClient = Objects.requireNonNull(lease.client(), "httpClient");
        this.ownsHttpClient = !lease.pooled();
    }

    /**
     * Releases any unpooled overflow {@link HttpClient} owned by this instance (closing JDK 21+
     * {@code SelectorManager} resources when applicable) and prevents further outbound requests.
     */
    @Override
    public void close() {
        if (closed.compareAndSet(false, true) && ownsHttpClient && httpClient instanceof AutoCloseable closeable) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // Best-effort cleanup of overflow HttpClient on JDK 21+
            }
        }
    }

    boolean isClosed() {
        return closed.get();
    }

    private static Duration validateTimeout(Duration timeout) {
        if (timeout == null || timeout.isZero() || timeout.isNegative() || timeout.compareTo(MAX_TIMEOUT) > 0) {
            throw new IllegalArgumentException(
                    "timeout must be positive and at most " + MAX_TIMEOUT.toSeconds() + " seconds.");
        }
        return timeout;
    }

    private static String validateOptionalClientId(String clientId) {
        if (clientId == null) {
            return null;
        }
        if (PaymosRedactor.containsControlChar(clientId)
                || PaymosRedactor.containsUnpairedSurrogate(clientId)) {
            throw new IllegalArgumentException(
                    "client_id must not contain control characters or unpaired surrogates.");
        }
        if (clientId.isBlank()) {
            return null;
        }
        String trimmed = clientId.trim();
        if (trimmed.length() > MAX_CLIENT_ID_LENGTH) {
            throw new IllegalArgumentException("client_id must be at most 200 characters.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed)) {
            throw new IllegalArgumentException("client_id must not contain embedded credential prefixes.");
        }
        return trimmed;
    }

    public String baseUrl() {
        return baseUrl;
    }

    public Duration connectTimeout() {
        return httpClient.connectTimeout().orElse(timeout);
    }

    public PaymosRedactor.KeyMetadata keyMetadata() {
        return keyMetadata;
    }

    /** Calls strictly unsigned {@code GET /v1/time} and validates {@code {"server_time": <int64>}}. */
    public ServerTimeResult fetchServerTime() {
        HttpResult res = executeWithRetry("GET", TIME_PATH, null, false);
        Map<String, Object> obj = parseJsonObjectOrThrow(res.body(), "GET /v1/time");
        Long serverTime = PaymosJson.getLong(obj, "server_time");
        if (serverTime == null) {
            throw new PaymosApiException(
                    "Paymos /v1/time response is missing integer field server_time.", 200, false, null);
        }
        if (serverTime < MIN_SERVER_TIME_SECONDS || serverTime > MAX_SERVER_TIME_SECONDS) {
            throw new PaymosApiException(
                    "Paymos /v1/time returned an out-of-bounds server_time value.", 200, false, null);
        }
        long local = clock.instant().getEpochSecond();
        long skew;
        try {
            skew = Math.subtractExact(serverTime, local);
        } catch (ArithmeticException ex) {
            throw new PaymosApiException("Local clock epoch timestamp is out of bounds.", 200, false, null);
        }
        return new ServerTimeResult(serverTime, local, skew);
    }

    /**
     * Calls signed {@code POST /v1/invoices} using a Payment key ({@code pk_*}), enforcing
     * response {@code is_test == isSandbox} and Hosted Checkout URL binding to {@code invoice_id}.
     */
    public InvoiceResponse createInvoice(CreateInvoiceRequest request) {
        Objects.requireNonNull(request, "request");
        PaymosSigner.validateRouteForCredential(INVOICES_PATH, keyMetadata);

        Map<String, Object> bodyMap = new LinkedHashMap<>();
        bodyMap.put("project_id", request.projectId());
        bodyMap.put("amount", request.amount());
        bodyMap.put("currency", request.currency());
        bodyMap.put("external_order_id", request.externalOrderId());
        if (request.network() != null) {
            bodyMap.put("network", request.network());
        }
        if (request.customerFeePercent() != null) {
            bodyMap.put("customer_fee_percent", request.customerFeePercent());
        }
        if (request.clientId() != null) {
            bodyMap.put("client_id", request.clientId());
        }
        if (request.products() != null) {
            List<Map<String, Object>> productMaps = new ArrayList<>(request.products().size());
            for (ProductLineItem item : request.products()) {
                Map<String, Object> pMap = new LinkedHashMap<>();
                pMap.put("title", item.title());
                if (item.description() != null) {
                    pMap.put("description", item.description());
                }
                pMap.put("quantity", item.quantity());
                pMap.put("unit_amount", item.unitAmount());
                productMaps.add(pMap);
            }
            bodyMap.put("products", productMaps);
        }

        String jsonBody = PaymosJson.stringify(bodyMap);
        HttpResult res = executeWithRetry("POST", INVOICES_PATH, jsonBody, true);
        Map<String, Object> parsed = parseJsonObjectOrThrow(res.body(), "POST /v1/invoices");
        return validateInvoiceResponse(parsed, res.status(), true);
    }

    /** Calls signed {@code GET /v1/invoices/{id}} requiring a prefixed {@code inv_*} identifier. */
    public InvoiceResponse getInvoice(String invoiceId) {
        String validId = PaymosCheckoutUrl.validateInvoiceId(invoiceId);
        String path = INVOICES_PATH + "/" + PaymosCheckoutUrl.encodePathSegment(validId);
        PaymosSigner.validateRouteForCredential(path, keyMetadata);
        HttpResult res = executeWithRetry("GET", path, "", true);
        Map<String, Object> parsed = parseJsonObjectOrThrow(res.body(), "GET /v1/invoices/{id}");
        InvoiceResponse response = validateInvoiceResponse(parsed, res.status(), false);
        if (!validId.equals(response.invoiceId())) {
            throw new PaymosApiException(
                    "Paymos GET /v1/invoices/{id} response invoice_id did not match requested invoice_id.",
                    res.status(),
                    false,
                    null
            );
        }
        return response;
    }

    /**
     * Calls signed {@code POST /v1/invoices/{id}/cancel} requiring {@code inv_*} and a non-empty
     * {@code reason} ({@code 1..500} UTF-16 code units) matching {@code CancelInvoiceRequest}.
     */
    public InvoiceResponse cancelInvoice(String invoiceId, String reason) {
        String validId = PaymosCheckoutUrl.validateInvoiceId(invoiceId);
        String validatedReason = validateCancelReason(reason);
        String path = INVOICES_PATH + "/" + PaymosCheckoutUrl.encodePathSegment(validId) + "/cancel";
        PaymosSigner.validateRouteForCredential(path, keyMetadata);

        Map<String, Object> bodyMap = new LinkedHashMap<>();
        bodyMap.put("reason", validatedReason);
        String jsonBody = PaymosJson.stringify(bodyMap);

        HttpResult res = executeWithRetry("POST", path, jsonBody, true);
        if (res.body() == null || res.body().isBlank()) {
            return new InvoiceResponse(
                    validId, PaymosCatalog.InvoiceStatus.CANCELLED.wireValue(), null, keyMetadata.isSandbox(), Map.of());
        }
        Map<String, Object> parsed = parseJsonObjectOrThrow(res.body(), "POST /v1/invoices/{id}/cancel");
        Boolean isTest = verifyResponseEnvironment(parsed, res.status(), false);
        String returnedId = extractStrictOptionalStringField(parsed, "invoice_id", res.status());
        final String validatedReturnedId;
        if (returnedId != null) {
            try {
                validatedReturnedId = PaymosCheckoutUrl.validateInvoiceId(returnedId);
            } catch (IllegalArgumentException ex) {
                throw new PaymosApiException(
                        "Paymos cancel response returned an invalid invoice_id.", res.status(), false, null);
            }
            if (!validId.equals(validatedReturnedId)) {
                throw new PaymosApiException(
                        "Paymos cancel response invoice_id did not match requested invoice_id.", res.status(), false, null);
            }
        } else {
            validatedReturnedId = validId;
        }
        String status = PaymosJson.getString(parsed, "status");
        return new InvoiceResponse(validatedReturnedId, status, null, isTest, parsed);
    }

    /**
     * Calls signed {@code POST /v1/refunds} sending ONLY server-calculated
     * {@code { invoice_id, mode, external_order_id }}.
     */
    public RefundResponse createRefund(CreateRefundRequest request) {
        Objects.requireNonNull(request, "request");
        PaymosSigner.validateRouteForCredential(REFUNDS_PATH, keyMetadata);

        Map<String, Object> bodyMap = new LinkedHashMap<>();
        bodyMap.put("invoice_id", request.invoiceId());
        bodyMap.put("mode", request.mode());
        bodyMap.put("external_order_id", request.externalOrderId());

        String jsonBody = PaymosJson.stringify(bodyMap);
        HttpResult res = executeWithRetry("POST", REFUNDS_PATH, jsonBody, true);
        Map<String, Object> parsed = parseJsonObjectOrThrow(res.body(), "POST /v1/refunds");
        verifyResponseEnvironment(parsed, res.status(), true);

        String withdrawalId = PaymosJson.getString(parsed, "withdrawal_id");
        if (withdrawalId == null || withdrawalId.isBlank()) {
            throw new PaymosApiException("Paymos refund response is missing withdrawal_id.", res.status(), false, null);
        }
        String safeWdrId;
        try {
            safeWdrId = PaymosCheckoutUrl.validateSafeIdentifier(withdrawalId, "withdrawal_id");
        } catch (IllegalArgumentException ex) {
            throw new PaymosApiException("Paymos refund response returned an invalid withdrawal_id.", res.status(), false, null);
        }

        String respInvId = extractStrictOptionalStringField(parsed, "invoice_id", res.status());
        if (respInvId != null && !request.invoiceId().equals(respInvId)) {
            throw new PaymosApiException(
                    "Paymos refund response invoice_id did not match requested invoice_id.", res.status(), false, null);
        }
        String respNetwork = extractStrictOptionalStringField(parsed, "network", res.status());
        if (respNetwork != null && (PaymosCatalog.isDepositOnlyNetwork(respNetwork)
                || !PaymosCatalog.isWithdrawalNetwork(respNetwork))) {
            throw new PaymosApiException(
                    "Paymos refund response returned an invalid withdrawal network.", res.status(), false, null);
        }

        String mode = PaymosJson.getString(parsed, "mode");
        String status = PaymosJson.getString(parsed, "status");
        return new RefundResponse(safeWdrId, request.invoiceId(), mode != null ? mode : request.mode(), status, parsed);
    }

    /**
     * Calls signed {@code POST /v1/payment-channels} sending ONLY {@code {project_id, external_id}}
     * per {@code CreatePaymentChannelRequest}, enforcing Payment key role ({@code pk_*}),
     * {@code is_test == isSandbox}, and validating EVERY {@code networks[].network} against the 11
     * supported Payment Channel networks (rejecting deposit-only {@code NEAR} and {@code SUI}) and
     * EVERY {@code networks[].tokens[].symbol} against the 5 supported crypto assets.
     */
    public PaymentChannelResponse createPaymentChannel(CreatePaymentChannelRequest request) {
        Objects.requireNonNull(request, "request");
        PaymosSigner.validateRouteForCredential(PAYMENT_CHANNELS_PATH, keyMetadata);

        Map<String, Object> bodyMap = new LinkedHashMap<>();
        bodyMap.put("project_id", request.projectId());
        bodyMap.put("external_id", request.externalId());

        String jsonBody = PaymosJson.stringify(bodyMap);
        HttpResult res = executeWithRetry("POST", PAYMENT_CHANNELS_PATH, jsonBody, true);
        Map<String, Object> parsed = parseJsonObjectOrThrow(res.body(), "POST /v1/payment-channels");
        Boolean isTest = verifyResponseEnvironment(parsed, res.status(), true);

        String channelId = extractStrictOptionalStringField(parsed, "id", res.status());
        if (channelId == null) {
            channelId = extractStrictOptionalStringField(parsed, "payment_channel_id", res.status());
        }
        if (channelId == null || channelId.isBlank()) {
            throw new PaymosApiException(
                    "Paymos payment channel response is missing id.", res.status(), false, null);
        }
        String safeChannelId;
        try {
            safeChannelId = PaymosCheckoutUrl.validateSafeIdentifier(channelId, "id");
        } catch (IllegalArgumentException ex) {
            throw new PaymosApiException(
                    "Paymos payment channel response returned an invalid channel id.", res.status(), false, null);
        }

        String respProjectId = extractStrictOptionalStringField(parsed, "project_id", res.status());
        if (respProjectId != null && !request.projectId().equals(respProjectId)) {
            throw new PaymosApiException(
                    "Paymos payment channel response project_id did not match requested project_id.",
                    res.status(), false, null);
        }
        String respExternalId = extractStrictOptionalStringField(parsed, "external_id", res.status());
        if (respExternalId != null && !request.externalId().equals(respExternalId)) {
            throw new PaymosApiException(
                    "Paymos payment channel response external_id did not match requested external_id.",
                    res.status(), false, null);
        }

        List<PaymentChannelNetwork> validatedNetworks = parsePaymentChannelNetworks(parsed, res.status());
        String status = extractStrictOptionalStringField(parsed, "status", res.status());
        return new PaymentChannelResponse(
                safeChannelId,
                respProjectId != null ? respProjectId : request.projectId(),
                respExternalId != null ? respExternalId : request.externalId(),
                status,
                isTest,
                validatedNetworks,
                parsed
        );
    }

    private static List<PaymentChannelNetwork> parsePaymentChannelNetworks(Map<String, Object> parsed, int status) {
        if (!parsed.containsKey("networks") || !(parsed.get("networks") instanceof List<?> rawNetworks)) {
            throw new PaymosApiException(
                    "Paymos payment channel response is missing required array field networks.",
                    status, false, null);
        }
        List<PaymentChannelNetwork> networks = new ArrayList<>(rawNetworks.size());
        for (Object rawNetEntry : rawNetworks) {
            if (!(rawNetEntry instanceof Map<?, ?> netObj)) {
                throw new PaymosApiException(
                        "Paymos payment channel networks entry must be a JSON object.", status, false, null);
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> netMap = (Map<String, Object>) netObj;
            String rawNetworkCode = extractStrictOptionalStringField(netMap, "network", status);
            if (rawNetworkCode == null || rawNetworkCode.isBlank()) {
                throw new PaymosApiException(
                        "Paymos payment channel network entry is missing required field network.",
                        status, false, null);
            }
            final String normalizedNet;
            try {
                normalizedNet = PaymosCatalog.normalizePaymentChannelNetwork(rawNetworkCode);
            } catch (IllegalArgumentException ex) {
                throw new PaymosApiException(
                        "Paymos payment channel response returned an unsupported or deposit-only network.",
                        status, false, null);
            }
            String netStatus = extractStrictOptionalStringField(netMap, "status", status);
            String address = extractStrictOptionalStringField(netMap, "address", status);

            if (!netMap.containsKey("tokens") || !(netMap.get("tokens") instanceof List<?> rawTokens)) {
                throw new PaymosApiException(
                        "Paymos payment channel network entry is missing required array field tokens.",
                        status, false, null);
            }
            List<PaymentChannelToken> tokens = new ArrayList<>(rawTokens.size());
            for (Object rawTokEntry : rawTokens) {
                if (!(rawTokEntry instanceof Map<?, ?> tokObj)) {
                    throw new PaymosApiException(
                            "Paymos payment channel token entry must be a JSON object.", status, false, null);
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> tokMap = (Map<String, Object>) tokObj;
                String rawSymbol = extractStrictOptionalStringField(tokMap, "symbol", status);
                if (rawSymbol == null || rawSymbol.isBlank()) {
                    throw new PaymosApiException(
                            "Paymos payment channel token entry is missing required field symbol.",
                            status, false, null);
                }
                final String normalizedSymbol;
                try {
                    normalizedSymbol = PaymosCatalog.normalizeCryptoAsset(rawSymbol);
                } catch (IllegalArgumentException ex) {
                    throw new PaymosApiException(
                            "Paymos payment channel response returned an unsupported token symbol.",
                            status, false, null);
                }
                String minDeposit = extractStrictOptionalStringField(tokMap, "minimum_deposit", status);
                tokens.add(new PaymentChannelToken(normalizedSymbol, minDeposit));
            }
            networks.add(new PaymentChannelNetwork(normalizedNet, netStatus, address, tokens));
        }
        return networks;
    }

    /** Calls signed {@code GET /v1/balances}. Requires a Payout key ({@code rk_*}); refuses {@code pk_*}. */
    public Map<String, Object> getBalances() {
        PaymosSigner.validateRouteForCredential(BALANCES_PATH, keyMetadata);
        HttpResult res = executeWithRetry("GET", BALANCES_PATH, "", true);
        Map<String, Object> parsed = parseJsonObjectOrThrow(res.body(), "GET /v1/balances");
        verifyResponseEnvironment(parsed, res.status(), false);
        return parsed;
    }

    /** Validates an optional cancellation reason string when non-blank. */
    public static String validateCancelReason(String reason) {
        if (reason == null
                || PaymosRedactor.containsControlChar(reason)
                || PaymosRedactor.containsUnpairedSurrogate(reason)) {
            throw new IllegalArgumentException(
                    "cancel reason must not contain control characters or unpaired surrogates.");
        }
        String trimmed = reason.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_CANCEL_REASON_LENGTH) {
            throw new IllegalArgumentException(
                    "cancel reason must be between 1 and " + MAX_CANCEL_REASON_LENGTH + " characters.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed)) {
            throw new IllegalArgumentException("cancel reason must not contain embedded credential prefixes.");
        }
        return trimmed;
    }

    private InvoiceResponse validateInvoiceResponse(Map<String, Object> parsed, int status, boolean requireIsTest) {
        Boolean isTest = verifyResponseEnvironment(parsed, status, requireIsTest);
        String invoiceId = PaymosJson.getString(parsed, "invoice_id");
        if (invoiceId == null || invoiceId.isBlank()) {
            throw new PaymosApiException("Paymos invoice response is missing invoice_id.", status, false, null);
        }
        String safeInvoiceId;
        try {
            safeInvoiceId = PaymosCheckoutUrl.validateInvoiceId(invoiceId);
        } catch (IllegalArgumentException ex) {
            throw new PaymosApiException(
                    "Paymos invoice response returned an invalid invoice_id.", status, false, null);
        }

        // Validate EVERY Hosted Checkout URL field present and bind strictly to safeInvoiceId.
        String validatedCheckoutUrl = null;
        for (String urlField : new String[]{"hosted_checkout_url", "payment_url", "checkout_url"}) {
            String rawUrl = extractStrictOptionalStringField(parsed, urlField, status);
            if (rawUrl != null) {
                try {
                    String verified = PaymosCheckoutUrl.validateBoundToInvoice(rawUrl, safeInvoiceId).toASCIIString();
                    if (validatedCheckoutUrl == null) {
                        validatedCheckoutUrl = verified;
                    }
                } catch (IllegalArgumentException ex) {
                    throw new PaymosApiException(
                            "Paymos invoice response returned a non-allowlisted or unbound Hosted Checkout URL.",
                            status,
                            false,
                            null
                    );
                }
            }
        }

        String invStatus = PaymosJson.getString(parsed, "status");
        return new InvoiceResponse(safeInvoiceId, invStatus, validatedCheckoutUrl, isTest, parsed);
    }

    private Boolean verifyResponseEnvironment(Map<String, Object> parsed, int status, boolean required) {
        if (!parsed.containsKey("is_test")) {
            if (required) {
                throw new PaymosApiException(
                        "Paymos API response is missing required boolean field is_test.", status, false, null);
            }
            return null;
        }
        Object raw = parsed.get("is_test");
        if (!(raw instanceof Boolean isTest)) {
            throw new PaymosApiException(
                    "Paymos API response returned non-boolean field is_test.", status, false, null);
        }
        if (isTest != keyMetadata.isSandbox()) {
            throw new PaymosApiException(
                    "Paymos API response is_test=" + isTest
                            + " does not match configured credential environment (isSandbox="
                            + keyMetadata.isSandbox() + ").",
                    status,
                    false,
                    null
            );
        }
        return isTest;
    }

    private static String extractStrictOptionalStringField(Map<String, Object> map, String field, int status) {
        if (!map.containsKey(field)) {
            return null;
        }
        Object raw = map.get(field);
        if (raw == null) {
            return null;
        }
        if (raw instanceof String s) {
            return s;
        }
        throw new PaymosApiException(
                "Paymos API response returned non-string field '" + field + "'.", status, false, null);
    }

    private record HttpResult(int status, String body) {
    }

    private HttpResult executeWithRetry(String method, String path, String body, boolean signed) {
        if (closed.get()) {
            throw new IllegalStateException("PaymosApiClient has been closed.");
        }
        if (signed) {
            PaymosSigner.validateRouteForCredential(path, keyMetadata);
        }
        boolean idempotentRead = "GET".equals(method) || "HEAD".equals(method) || "OPTIONS".equals(method);
        byte[] bodyBytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);

        int attempt = 0;
        while (true) {
            attempt++;
            try {
                HttpResponse<String> response = sendOnce(method, path, bodyBytes, signed);
                int status = response.statusCode();
                String respBody = response.body() == null ? "" : response.body();

                if (status >= 200 && status <= 299) {
                    return new HttpResult(status, respBody);
                }

                if (status >= 300 && status <= 399) {
                    throw new PaymosApiException(
                            "Paymos API rejected unexpected HTTP redirect (" + status + ").",
                            status,
                            false,
                            PaymosProblemDetails.localError(
                                    502,
                                    "bad_gateway",
                                    "Unexpected Redirect",
                                    "Paymos API client rejected an unexpected HTTP redirect."
                            )
                    );
                }

                boolean canRetryInternally = (status == 429) || (idempotentRead && status >= 500 && status <= 599);
                if (canRetryInternally && attempt <= maxRetries) {
                    sleepBackoff(attempt, response.headers().firstValue("Retry-After").orElse(null));
                    continue;
                }

                // Mark 429 and 5xx as transient/retriable so Pulsar Sink fails & redelivers cleanly.
                boolean transientStatus = (status == 429) || (status >= 500 && status <= 599);
                PaymosProblemDetails problem = PaymosProblemDetails.parseOrFallback(status, respBody, apiSecret, apiKey);
                String safeSummary = PaymosRedactor.redactAndTruncate(problem.toSafeSummary(), 400, apiSecret, apiKey);
                throw new PaymosApiException(safeSummary, status, transientStatus, problem);
            } catch (PaymosApiException ex) {
                if (ex.statusCode() == 0 && ex.isRetriable() && idempotentRead && attempt <= maxRetries) {
                    sleepBackoff(attempt, null);
                    continue;
                }
                throw ex;
            }
        }
    }

    private HttpResponse<String> sendOnce(String method, String path, byte[] bodyBytes, boolean signed) {
        URI targetUri = URI.create(baseUrl + path);
        HttpRequest.Builder builder = HttpRequest.newBuilder(targetUri)
                .timeout(timeout)
                .header("Accept", "application/json")
                .header("User-Agent", PaymosCatalog.USER_AGENT);

        if (signed) {
            long ts = clock.instant().getEpochSecond();
            PaymosSigner.SignedRequest sr = PaymosSigner.signRequest(
                    apiKey, apiSecret, method, path, Map.of(), bodyBytes, ts);
            builder.header(PaymosCatalog.AUTHORIZATION_HEADER, sr.authorization());
            builder.header(PaymosCatalog.REQUEST_TIMESTAMP_HEADER, sr.timestamp());
        }

        if ("GET".equals(method)) {
            builder.GET();
        } else if ("POST".equals(method)) {
            if (bodyBytes.length > 0) {
                builder.header("Content-Type", "application/json; charset=utf-8");
                builder.POST(HttpRequest.BodyPublishers.ofByteArray(bodyBytes));
            } else {
                builder.POST(HttpRequest.BodyPublishers.noBody());
            }
        } else {
            throw new IllegalArgumentException("Unsupported HTTP method.");
        }

        HttpRequest request = builder.build();
        try {
            CompletableFuture<HttpResponse<String>> future =
                    httpClient.sendAsync(request, info -> new BoundedUtf8BodySubscriber(maxResponseBytes, info.statusCode()));
            try {
                return future.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
            } catch (TimeoutException timeoutEx) {
                future.cancel(true);
                throw new PaymosApiException("Paymos API request timed out.", 0, true, null);
            } catch (InterruptedException interrupted) {
                future.cancel(true);
                Thread.currentThread().interrupt();
                throw new PaymosApiException("Paymos API request was interrupted.", 0, false, null);
            } catch (ExecutionException execEx) {
                Throwable cause = execEx.getCause();
                if (cause instanceof PayloadTooLargeException ptle) {
                    boolean transientStatus = ptle.statusCode == 429 || (ptle.statusCode >= 500 && ptle.statusCode <= 599);
                    throw new PaymosApiException(
                            "Paymos API response exceeded maximum allowed size.", ptle.statusCode, transientStatus, null);
                }
                if (cause instanceof InvalidUtf8Exception utfEx) {
                    boolean transientStatus = utfEx.statusCode == 429 || (utfEx.statusCode >= 500 && utfEx.statusCode <= 599);
                    throw new PaymosApiException(
                            "Paymos API response was not valid UTF-8.", utfEx.statusCode, transientStatus, null);
                }
                if (cause instanceof HttpTimeoutException) {
                    throw new PaymosApiException("Paymos API request timed out.", 0, true, null);
                }
                if (cause instanceof SSLException) {
                    throw new PaymosApiException("Paymos API TLS handshake failed.", 0, false, null);
                }
                if (cause instanceof ConnectException) {
                    throw new PaymosApiException("Unable to connect to Paymos API.", 0, true, null);
                }
                throw new PaymosApiException("Paymos API transport request failed.", 0, true, null);
            }
        } catch (PaymosApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new PaymosApiException("Paymos API request failed.", 0, false, null);
        }
    }

    static long computeRetryDelayMs(long baseDelayMs, int attempt, String retryAfterHeader) {
        long delayMs = baseDelayMs * (1L << Math.min(Math.max(0, attempt - 1), 4));
        if (retryAfterHeader != null && !retryAfterHeader.isBlank()) {
            try {
                long retryAfterSec = Long.parseLong(retryAfterHeader.trim());
                if (retryAfterSec >= 0L) {
                    long clampedSec = Math.min(retryAfterSec, MAX_RETRY_AFTER_MS / 1000L);
                    delayMs = clampedSec * 1000L;
                }
            } catch (NumberFormatException ignored) {
                // Fall back to computed exponential backoff
            }
        }
        return Math.min(Math.max(0L, delayMs), MAX_RETRY_AFTER_MS);
    }

    private void sleepBackoff(int attempt, String retryAfterHeader) {
        long delayMs = computeRetryDelayMs(baseDelayMs, attempt, retryAfterHeader);
        if (delayMs <= 0L) {
            return;
        }
        try {
            Thread.sleep(delayMs);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new PaymosApiException("Paymos API retry backoff was interrupted.", 0, false, null);
        }
    }

    private Map<String, Object> parseJsonObjectOrThrow(String body, String operation) {
        if (body == null || body.isBlank()) {
            throw new PaymosApiException(operation + " returned an empty JSON response.", 200, false, null);
        }
        try {
            return PaymosJson.parseObject(body);
        } catch (PaymosJson.JsonException ex) {
            throw new PaymosApiException(operation + " returned invalid JSON.", 200, false, null);
        }
    }

    private static final class PayloadTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;
        final int statusCode;

        PayloadTooLargeException(int statusCode) {
            super("Response exceeded maximum size limit.");
            this.statusCode = statusCode;
        }
    }

    private static final class InvalidUtf8Exception extends IOException {
        private static final long serialVersionUID = 1L;
        final int statusCode;

        InvalidUtf8Exception(int statusCode) {
            super("Response is not valid UTF-8.");
            this.statusCode = statusCode;
        }
    }

    private static final class BoundedUtf8BodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final int statusCode;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private int totalBytes;

        BoundedUtf8BodySubscriber(int maxBytes, int statusCode) {
            this.maxBytes = maxBytes;
            this.statusCode = statusCode;
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer buf : items) {
                int remaining = buf.remaining();
                if (remaining == 0) {
                    continue;
                }
                if (totalBytes > maxBytes - remaining) {
                    if (subscription != null) {
                        subscription.cancel();
                    }
                    result.completeExceptionally(new PayloadTooLargeException(statusCode));
                    return;
                }
                byte[] chunk = new byte[remaining];
                buf.get(chunk);
                buffer.write(chunk, 0, remaining);
                totalBytes += remaining;
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            if (result.isDone()) {
                return;
            }
            byte[] rawBytes = buffer.toByteArray();
            boolean isSuccess = statusCode >= 200 && statusCode <= 299;
            try {
                String text = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(isSuccess ? CodingErrorAction.REPORT : CodingErrorAction.REPLACE)
                        .onUnmappableCharacter(isSuccess ? CodingErrorAction.REPORT : CodingErrorAction.REPLACE)
                        .decode(ByteBuffer.wrap(rawBytes))
                        .toString();
                result.complete(text);
            } catch (CharacterCodingException ex) {
                result.completeExceptionally(new InvalidUtf8Exception(statusCode));
            }
        }
    }
}
