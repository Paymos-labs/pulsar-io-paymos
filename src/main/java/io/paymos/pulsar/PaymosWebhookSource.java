package io.paymos.pulsar;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.apache.pulsar.functions.api.Record;
import org.apache.pulsar.io.core.PushSource;
import org.apache.pulsar.io.core.SourceContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Apache Pulsar IO {@link PushSource} embedding a hardened JDK {@link HttpServer} listener for
 * verified Paymos webhook deliveries.
 *
 * <p>Security &amp; protocol guarantees:
 * <ul>
 *   <li>Strict HTTP framing: {@code POST} only ({@code 405 Allow: POST}), method-override header
 *       and multi-pass decoded {@code _method} query rejection ({@code 405} / {@code 400}),
 *       duplicate {@code Host}/{@code Content-Length}/{@code Content-Encoding}, conflicting
 *       {@code Content-Length} + {@code Transfer-Encoding}, invalid {@code Transfer-Encoding}, and
 *       premature-EOF truncation rejection ({@code 400}), non-identity {@code Content-Encoding}
 *       rejection ({@code 415}), strict {@code application/json} {@code Content-Type} enforcement
 *       without unknown or duplicate parameters ({@code 415}), header count/byte caps ({@code 431}),
 *       streaming {@code <= 1 MiB} body cap ({@code 413}), and non-blocking body read deadline
 *       watchdog ({@code 408})</li>
 *   <li>Constant-time dual-secret {@code X-Webhook-Signature} verification ({@code webhookSecret} +
 *       optional {@code secondaryWebhookSecret}) with {@code ±toleranceSeconds} replay window and
 *       strict alias rejection ({@code 401})</li>
 *   <li>Strict RFC 8259 JSON parsing (rejects NaN/Infinity/lone surrogates/duplicate keys/depth
 *       &gt; 32) and Paymos domain invariant enforcement ({@code invoice.paid_late} terminal state
 *       + {@code paid_late_at}, {@code NEAR}/{@code SUI} rejection on withdrawal/channel events,
 *       Hosted Checkout URL binding to {@code invoice_id}, string-only financial fields) ({@code 400})</li>
 *   <li>Bounded FIFO + TTL idempotency deduplication partitioned by {@code is_test} with proactive
 *       expired-head eviction and separate in-flight conflict tracking ({@code 503 Retry-After: 5}
 *       on concurrent in-flight duplicates or publish failure; commits only after Pulsar enqueue)</li>
 *   <li>Publishes {@link PaymosWebhookRecord} with partition key {@code "<live|test>:<resource_id>"}
 *       for Pulsar {@code Key_Shared} ordering, sanitized message properties, and zero secret
 *       leakage across payloads, properties, logs, and RFC 9457 {@link PaymosProblemDetails}</li>
 * </ul>
 *
 * <p><strong>Production reverse-proxy &amp; JDK header timeout note:</strong> The embedded body
 * read watchdog enforces {@code readTimeoutMs} after HTTP headers arrive without ever performing
 * blocking socket I/O on the watchdog thread. For header-phase Slowloris protection in production,
 * terminate TLS behind a reverse proxy with strict header read timeouts and/or set JVM properties
 * {@code -Dsun.net.httpserver.maxReqTime=15} and {@code -Dsun.net.httpserver.maxRspTime=15}.
 */
public final class PaymosWebhookSource extends PushSource<String> {

    private static final Logger LOG = LoggerFactory.getLogger(PaymosWebhookSource.class);
    private static final AtomicInteger WORKER_THREAD_SEQ = new AtomicInteger(1);

    static final int HTTP_CORE_THREADS = 4;
    static final int HTTP_MAX_THREADS = 16;
    static final int HTTP_OVERFLOW_503_THREADS = 4;
    static final int HTTP_WORK_QUEUE_CAPACITY = 64;
    static final int MAX_HEADER_COUNT = 64;
    static final int MAX_TOTAL_HEADER_BYTES = 16 * 1024;

    private final Clock clock;
    private final Consumer<Record<String>> customPublisher;
    private final int maxConcurrentRequests;
    private final AtomicInteger activeRequests = new AtomicInteger(0);
    private final AtomicInteger pendingRecords = new AtomicInteger(0);
    private final Object lifecycleLock = new Object();
    private final Object dedupLock = new Object();
    private final Map<DigestKey, Object> inFlightDeliveries = new HashMap<>();

    private volatile PaymosWebhookSourceConfig config;
    private volatile SourceContext sourceContext;
    private volatile HttpServer httpServer;
    private volatile ThreadPoolExecutor httpExecutor;
    private volatile ScheduledExecutorService readWatchdog;
    private volatile String[] activeSecrets;
    private volatile PartitionedDedupCache dedupCache;

    /** Default no-arg constructor required by the Apache Pulsar IO runtime. */
    public PaymosWebhookSource() {
        this(Clock.systemUTC(), null, HTTP_MAX_THREADS);
    }

    /** Package-private constructor allowing deterministic clock and publish-failure injection in tests. */
    PaymosWebhookSource(Clock clock, Consumer<Record<String>> customPublisher) {
        this(clock, customPublisher, HTTP_MAX_THREADS);
    }

    /** Package-private constructor allowing deterministic clock, publisher, and concurrency limit in tests. */
    PaymosWebhookSource(Clock clock, Consumer<Record<String>> customPublisher, int maxConcurrentRequests) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.customPublisher = customPublisher;
        if (maxConcurrentRequests < 1 || maxConcurrentRequests > 64) {
            throw new IllegalArgumentException("maxConcurrentRequests must be between 1 and 64.");
        }
        this.maxConcurrentRequests = maxConcurrentRequests;
    }

    @Override
    public int getQueueLength() {
        return PaymosWebhookSourceConfig.MAX_PENDING_RECORDS;
    }

    private static final class DigestKey {
        private final byte[] digest;
        private final int hashCode;

        private DigestKey(byte[] digest) {
            this.digest = digest;
            this.hashCode = Arrays.hashCode(digest);
        }

        static DigestKey ofPartitionedEvent(boolean isTest, String eventId) {
            String keyMaterial = (isTest ? "test:" : "live:") + eventId;
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256")
                        .digest(keyMaterial.getBytes(StandardCharsets.UTF_8));
                return new DigestKey(hash);
            } catch (NoSuchAlgorithmException ex) {
                throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
            }
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof DigestKey other && Arrays.equals(this.digest, other.digest);
        }

        @Override
        public int hashCode() {
            return hashCode;
        }
    }

    private static final class PartitionedDedupCache extends LinkedHashMap<DigestKey, Long> {
        private static final long serialVersionUID = 1L;
        private final int maxEntries;

        PartitionedDedupCache(int maxEntries) {
            // Strict FIFO insertion order (accessOrder = false) with proactive expired-head eviction.
            super(Math.min(maxEntries, 256), 0.75f, false);
            this.maxEntries = maxEntries;
        }

        @Override
        protected boolean removeEldestEntry(Map.Entry<DigestKey, Long> eldest) {
            return size() > maxEntries;
        }

        void evictExpiredHead(long nowSeconds) {
            Iterator<Map.Entry<DigestKey, Long>> it = entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<DigestKey, Long> eldest = it.next();
                if (eldest.getValue() <= nowSeconds) {
                    it.remove();
                } else {
                    break;
                }
            }
        }

        boolean isDuplicate(DigestKey key, long nowSeconds) {
            evictExpiredHead(nowSeconds);
            Long expiresAt = get(key);
            if (expiresAt == null) {
                return false;
            }
            if (expiresAt <= nowSeconds) {
                remove(key);
                return false;
            }
            return true;
        }

        void record(DigestKey key, long nowSeconds, long ttlSeconds) {
            evictExpiredHead(nowSeconds);
            remove(key);
            long effectiveTtl = Math.max(1L, ttlSeconds);
            long expiresAt = (Long.MAX_VALUE - effectiveTtl < nowSeconds)
                    ? Long.MAX_VALUE
                    : nowSeconds + effectiveTtl;
            put(key, expiresAt);
        }
    }

    @Override
    public void open(Map<String, Object> rawConfig, SourceContext context) throws Exception {
        synchronized (lifecycleLock) {
            if (this.httpServer != null) {
                throw new IllegalStateException("PaymosWebhookSource is already open.");
            }
            PaymosWebhookSourceConfig cfg = PaymosWebhookSourceConfig.load(rawConfig, context);
            String primary = cfg.webhookSecret();
            String secondary = cfg.secondaryWebhookSecret();
            String[] secrets = secondary == null ? new String[]{primary} : new String[]{primary, secondary};

            ThreadFactory workerFactory = runnable -> {
                Thread t = new Thread(runnable, "paymos-pulsar-webhook-http-" + WORKER_THREAD_SEQ.getAndIncrement());
                t.setDaemon(true);
                return t;
            };
            int poolThreads = maxConcurrentRequests + HTTP_OVERFLOW_503_THREADS;
            ThreadPoolExecutor executor = new ThreadPoolExecutor(
                    poolThreads,
                    poolThreads,
                    30L,
                    TimeUnit.SECONDS,
                    new ArrayBlockingQueue<>(HTTP_WORK_QUEUE_CAPACITY),
                    workerFactory,
                    (runnable, pool) -> {
                        LOG.warn("Paymos webhook HTTP worker queue saturated; rejecting incoming delivery.");
                        throw new RejectedExecutionException("Paymos webhook HTTP worker queue saturated.");
                    }
            );
            executor.allowCoreThreadTimeOut(true);

            ScheduledExecutorService watchdog = Executors.newSingleThreadScheduledExecutor(runnable -> {
                Thread t = new Thread(runnable, "paymos-pulsar-webhook-watchdog-" + WORKER_THREAD_SEQ.getAndIncrement());
                t.setDaemon(true);
                return t;
            });

            HttpServer server = null;
            try {
                InetSocketAddress bindAddr = new InetSocketAddress(cfg.bindHost(), cfg.bindPort());
                server = HttpServer.create(bindAddr, 128);
                server.setExecutor(executor);
                server.createContext("/", this::handleExchange);

                this.config = cfg;
                this.sourceContext = context;
                this.activeSecrets = secrets;
                synchronized (dedupLock) {
                    this.dedupCache = new PartitionedDedupCache(cfg.dedupMaxEntries());
                    this.inFlightDeliveries.clear();
                }
                this.pendingRecords.set(0);
                this.httpExecutor = executor;
                this.readWatchdog = watchdog;
                this.httpServer = server;

                server.start();
                LOG.info(
                        "Paymos Pulsar IO webhook source started on http://{}:{}{}",
                        cfg.bindHost(),
                        server.getAddress().getPort(),
                        cfg.webhookPath()
                );
            } catch (IOException | RuntimeException ex) {
                if (server != null) {
                    server.stop(0);
                }
                shutdownExecutor(executor);
                shutdownExecutor(watchdog);
                clearState();
                throw new IOException("Failed to start Paymos webhook HTTP listener on configured bind address.", ex);
            }
        }
    }

    @Override
    public Record<String> read() throws Exception {
        Record<String> record = super.read();
        if (record != null) {
            pendingRecords.updateAndGet(cur -> Math.max(0, cur - 1));
        }
        return record;
    }

    @Override
    public void close() {
        synchronized (lifecycleLock) {
            HttpServer server = this.httpServer;
            this.httpServer = null;
            if (server != null) {
                server.stop(1);
            }
            ThreadPoolExecutor executor = this.httpExecutor;
            this.httpExecutor = null;
            shutdownExecutor(executor);

            ScheduledExecutorService watchdog = this.readWatchdog;
            this.readWatchdog = null;
            shutdownExecutor(watchdog);

            clearState();
            LOG.info("Paymos Pulsar IO webhook source stopped.");
        }
    }

    /** Returns the bound TCP port of the embedded HTTP listener (useful when {@code bindPort=0}). */
    public int listeningPort() {
        HttpServer server = this.httpServer;
        if (server == null) {
            throw new IllegalStateException("Paymos webhook HTTP server is not running.");
        }
        return server.getAddress().getPort();
    }

    private void clearState() {
        this.activeSecrets = null;
        synchronized (dedupLock) {
            this.dedupCache = null;
            this.inFlightDeliveries.clear();
        }
        this.sourceContext = null;
        this.config = null;
        this.pendingRecords.set(0);
    }

    private void publishToPulsar(Record<String> record) {
        if (customPublisher != null) {
            customPublisher.accept(record);
        } else {
            consume(record);
        }
    }

    private void handleExchange(HttpExchange exchange) {
        PaymosWebhookSourceConfig localConfig = this.config;
        String[] localSecrets = this.activeSecrets;
        PartitionedDedupCache localDedup = this.dedupCache;
        ScheduledExecutorService localWatchdog = this.readWatchdog;

        int concurrent = activeRequests.incrementAndGet();
        try (exchange) {
            if (localConfig == null || localDedup == null) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                503, "unavailable", "Service Unavailable", "Webhook listener is shutting down."),
                        Map.of("Retry-After", "5")
                );
                return;
            }
            if (concurrent > maxConcurrentRequests) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                503,
                                "unavailable",
                                "Service Unavailable",
                                "Webhook listener concurrency limit reached; please retry delivery later.",
                                localSecrets
                        ),
                        Map.of("Retry-After", "5")
                );
                return;
            }

            Headers requestHeaders = exchange.getRequestHeaders();
            if (!withinHeaderBounds(requestHeaders)) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                431,
                                "request_header_fields_too_large",
                                "Request Header Fields Too Large",
                                "Request headers exceed maximum allowed count or byte limit.",
                                localSecrets
                        ),
                        null
                );
                return;
            }

            String rawPath = exchange.getRequestURI() == null ? null : exchange.getRequestURI().getRawPath();
            if (!localConfig.webhookPath().equals(rawPath)) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                404, "not_found", "Not Found", "Webhook endpoint not found.", localSecrets),
                        null
                );
                return;
            }

            // 1. Strict HTTP method & method-override check (405 Allow: POST)
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                405,
                                "method_not_allowed",
                                "Method Not Allowed",
                                "Only HTTP POST deliveries are permitted on this webhook endpoint.",
                                localSecrets
                        ),
                        Map.of("Allow", "POST")
                );
                return;
            }

            String rawQuery = exchange.getRequestURI() == null ? null : exchange.getRequestURI().getRawQuery();
            QueryCheckResult queryCheck = inspectMethodOverrideAndQuery(requestHeaders, rawQuery);
            if (queryCheck == QueryCheckResult.METHOD_OVERRIDE) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                405,
                                "method_not_allowed",
                                "Method Not Allowed",
                                "HTTP method overrides are not permitted on this webhook endpoint.",
                                localSecrets
                        ),
                        Map.of("Allow", "POST")
                );
                return;
            }

            // 2. Strict framing checks (413 declared CL > cap, 400 CL+TE / invalid TE / duplicate Host/CL/CE / query bomb, 415 CE)
            FramingValidation framing = validateFramingHeaders(
                    requestHeaders, localConfig.maxBodyBytes(), queryCheck, localSecrets);
            if (framing.error() != null) {
                sendProblem(exchange, framing.error(), null);
                return;
            }

            // 3. Strict Content-Type (application/json; optional single charset=utf-8 only -> 415)
            PaymosProblemDetails mediaError = validateContentTypeHeader(requestHeaders, localSecrets);
            if (mediaError != null) {
                sendProblem(exchange, mediaError, null);
                return;
            }

            // 4. Bounded streaming body read with non-blocking read watchdog (413 / 408 / 400 truncated EOF)
            BodyReadOutcome bodyRead = readBoundedBodyWithDeadline(
                    exchange,
                    localConfig.maxBodyBytes(),
                    localConfig.readTimeoutMs(),
                    framing.declaredContentLength(),
                    localWatchdog
            );
            if (bodyRead.timedOut()) {
                try {
                    sendProblem(
                            exchange,
                            PaymosProblemDetails.localError(
                                    408,
                                    "request_timeout",
                                    "Request Timeout",
                                    "Webhook request body read exceeded deadline.",
                                    localSecrets
                            ),
                            null
                    );
                } catch (IOException | RuntimeException ignored) {
                    // Underlying socket already aborted by interrupt on stalled Slowloris peer
                }
                return;
            }
            if (bodyRead.tooLarge()) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                413,
                                "payload_too_large",
                                "Payload Too Large",
                                "Webhook request body exceeds the configured byte limit.",
                                localSecrets
                        ),
                        null
                );
                return;
            }
            if (bodyRead.truncated()) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                "validation",
                                "Bad Request",
                                "Webhook request body was truncated before reaching declared Content-Length.",
                                localSecrets
                        ),
                        null
                );
                return;
            }
            byte[] rawBody = bodyRead.bytes();

            long nowSeconds = clock.instant().getEpochSecond();
            PaymosWebhookVerifier.VerificationResult check = PaymosWebhookVerifier.verifyMultiHeaders(
                    localConfig.webhookSecret(),
                    localConfig.secondaryWebhookSecret(),
                    requestHeaders,
                    rawBody,
                    nowSeconds,
                    localConfig.toleranceSeconds(),
                    localConfig.maxBodyBytes()
            );

            if (!check.valid()) {
                recordMetricSafe("paymos_webhook_rejected_total", 1.0);
                sendProblem(exchange, mapVerificationFailure(check.reason(), localSecrets), null);
                return;
            }

            PaymosWebhookVerifier.ParsedEvent event = check.event();
            if (event == null) {
                recordMetricSafe("paymos_webhook_rejected_total", 1.0);
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                "invalid_webhook_payload",
                                "Bad Request",
                                "Webhook signature verified, but the JSON event envelope is invalid.",
                                localSecrets
                        ),
                        null
                );
                return;
            }

            PaymosWebhookVerifier.DomainCheckResult domainCheck =
                    PaymosWebhookVerifier.validateDomainInvariants(event);
            if (!domainCheck.valid()) {
                recordMetricSafe("paymos_webhook_rejected_total", 1.0);
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                domainCheck.code(),
                                "Bad Request",
                                domainCheck.message(),
                                localSecrets
                        ),
                        null
                );
                return;
            }

            // M-3: Require explicit boolean data.is_test when connector is locked to live or sandbox.
            Boolean rawIsTest = event.isTestFlag();
            if (("live".equals(localConfig.expectedEnvironment())
                    || "sandbox".equals(localConfig.expectedEnvironment())) && rawIsTest == null) {
                recordMetricSafe("paymos_webhook_rejected_total", 1.0);
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                "environment_mismatch",
                                "Bad Request",
                                "Webhook event is missing required boolean field data.is_test for environment-locked connector.",
                                localSecrets
                        ),
                        null
                );
                return;
            }

            boolean isTest = Boolean.TRUE.equals(rawIsTest);
            if ("live".equals(localConfig.expectedEnvironment()) && isTest) {
                recordMetricSafe("paymos_webhook_rejected_total", 1.0);
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                "environment_mismatch",
                                "Bad Request",
                                "Sandbox webhook event rejected by live-only connector configuration.",
                                localSecrets
                        ),
                        null
                );
                return;
            }
            if ("sandbox".equals(localConfig.expectedEnvironment()) && !isTest) {
                recordMetricSafe("paymos_webhook_rejected_total", 1.0);
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                "environment_mismatch",
                                "Bad Request",
                                "Live webhook event rejected by sandbox-only connector configuration.",
                                localSecrets
                        ),
                        null
                );
                return;
            }

            String rawPayloadUtf8 = new String(rawBody, StandardCharsets.UTF_8);
            if (rawPayloadUtf8.startsWith("\uFEFF")) {
                rawPayloadUtf8 = rawPayloadUtf8.substring(1);
            }
            String safePayload = PaymosRedactor.redactSecrets(rawPayloadUtf8, localSecrets);

            final String safeResourceId;
            try {
                String candidate = PaymosRedactor.sanitizeForDisplay(event.resourceId(), localSecrets);
                if (candidate.isEmpty()) {
                    candidate = event.eventId();
                }
                safeResourceId = PaymosCheckoutUrl.validateSafeIdentifier(candidate, "resource_id");
            } catch (IllegalArgumentException ex) {
                recordMetricSafe("paymos_webhook_rejected_total", 1.0);
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                "invalid_webhook_payload",
                                "Bad Request",
                                "Webhook resource identifier failed strict bounds validation.",
                                localSecrets
                        ),
                        null
                );
                return;
            }
            String partitionKey = (isTest ? "test:" : "live:") + safeResourceId;

            Map<String, String> props = new LinkedHashMap<>();
            props.put("paymos.event_type", event.eventType());
            props.put("paymos.event_id", event.eventId());
            props.put("paymos.is_test", Boolean.toString(isTest));
            props.put("paymos.resource_id", safeResourceId);
            String rawStatus = PaymosJson.getString(event.data(), "status");
            if (rawStatus != null && !rawStatus.isBlank()) {
                String safeStatus = PaymosRedactor.sanitizeForDisplay(rawStatus, localSecrets);
                if (!PaymosWebhookVerifier.isSafeStatusToken(safeStatus)) {
                    recordMetricSafe("paymos_webhook_rejected_total", 1.0);
                    sendProblem(
                            exchange,
                            PaymosProblemDetails.localError(
                                    400,
                                    "invalid_webhook_payload",
                                    "Bad Request",
                                    "Webhook status field failed strict bounds validation.",
                                    localSecrets
                            ),
                            null
                    );
                    return;
                }
                props.put("paymos.status", safeStatus);
            }

            // H-4: Separate in-flight tracking from committed dedupCache so concurrent duplicates
            // return 503 Retry-After: 5 instead of falsely acknowledging 200 duplicate:true.
            DigestKey dedupKey = DigestKey.ofPartitionedEvent(isTest, event.eventId());
            Object inFlightToken = new Object();
            boolean isDuplicate = false;
            boolean isInFlight = false;
            boolean queueFull = false;
            synchronized (dedupLock) {
                if (localDedup.isDuplicate(dedupKey, nowSeconds)) {
                    isDuplicate = true;
                } else if (inFlightDeliveries.containsKey(dedupKey)) {
                    isInFlight = true;
                } else if (pendingRecords.get() >= localConfig.maxPendingRecords()) {
                    queueFull = true;
                } else {
                    inFlightDeliveries.put(dedupKey, inFlightToken);
                    pendingRecords.incrementAndGet();
                }
            }

            if (isDuplicate) {
                recordMetricSafe("paymos_webhook_duplicate_total", 1.0);
                Map<String, Object> dupAck = new LinkedHashMap<>();
                dupAck.put("received", true);
                dupAck.put("duplicate", true);
                dupAck.put("event_id", event.eventId());
                sendJsonAck(exchange, dupAck);
                return;
            }
            if (isInFlight) {
                recordMetricSafe("paymos_webhook_inflight_conflict_total", 1.0);
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                503,
                                "unavailable",
                                "Service Unavailable",
                                "Webhook event is currently being processed; please retry delivery.",
                                localSecrets
                        ),
                        Map.of("Retry-After", "5")
                );
                return;
            }
            if (queueFull) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                503,
                                "unavailable",
                                "Service Unavailable",
                                "Webhook ingestion queue is full; please retry delivery later.",
                                localSecrets
                        ),
                        Map.of("Retry-After", "5")
                );
                return;
            }

            String destTopic = sourceContext == null ? null : sourceContext.getOutputTopic();
            PaymosWebhookRecord record = new PaymosWebhookRecord(
                    partitionKey,
                    safePayload,
                    event.occurredAt() * 1000L,
                    props,
                    destTopic,
                    null,
                    null
            );

            boolean committed = false;
            try {
                publishToPulsar(record);
                long commitNow = Math.max(nowSeconds, clock.instant().getEpochSecond());
                synchronized (dedupLock) {
                    if (inFlightDeliveries.remove(dedupKey, inFlightToken)) {
                        localDedup.record(dedupKey, commitNow, localConfig.dedupTtlSeconds());
                    }
                    committed = true;
                }
            } catch (RuntimeException publishEx) {
                recordMetricSafe("paymos_webhook_publish_failed_total", 1.0);
                LOG.warn("Failed to publish verified Paymos webhook event {} to Pulsar; retry permitted.",
                        event.eventId());
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                503,
                                "unavailable",
                                "Service Unavailable",
                                "Failed to enqueue verified webhook event to Pulsar; please retry delivery.",
                                localSecrets
                        ),
                        Map.of("Retry-After", "5")
                );
                return;
            } finally {
                if (!committed) {
                    synchronized (dedupLock) {
                        inFlightDeliveries.remove(dedupKey, inFlightToken);
                    }
                    pendingRecords.updateAndGet(cur -> Math.max(0, cur - 1));
                }
            }

            recordMetricSafe("paymos_webhook_accepted_total", 1.0);
            Map<String, Object> ack = new LinkedHashMap<>();
            ack.put("received", true);
            ack.put("event_id", event.eventId());
            sendJsonAck(exchange, ack);
        } catch (IOException | RuntimeException ex) {
            LOG.warn("Paymos webhook HTTP request processing failed.");
            try {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                500, "server", "Server Error", "Unable to process webhook request.", localSecrets),
                        null
                );
            } catch (IOException ignored) {
                // Connection closed before response could be flushed
            }
        } finally {
            activeRequests.decrementAndGet();
        }
    }

    private void recordMetricSafe(String name, double value) {
        SourceContext ctx = this.sourceContext;
        if (ctx != null) {
            try {
                ctx.recordMetric(name, value);
            } catch (RuntimeException ignored) {
                // Metrics backend optional in unit tests
            }
        }
    }

    enum QueryCheckResult {
        OK,
        METHOD_OVERRIDE,
        MALFORMED_OR_BOMB
    }

    private record FramingValidation(Long declaredContentLength, PaymosProblemDetails error) {
    }

    static QueryCheckResult inspectMethodOverrideAndQuery(Headers headers, String rawQuery) {
        if (headers != null) {
            for (String key : headers.keySet()) {
                if (key == null) {
                    continue;
                }
                String lower = key.toLowerCase(Locale.ROOT);
                if ("x-http-method-override".equals(lower)
                        || "x-http-method".equals(lower)
                        || "x-method-override".equals(lower)) {
                    return QueryCheckResult.METHOD_OVERRIDE;
                }
            }
        }
        if (rawQuery == null || rawQuery.isEmpty()) {
            return QueryCheckResult.OK;
        }
        // R2-L2: Check explicit pass-0 `_method` BEFORE malformed `%XX` so `?_method=DELETE&x=%ZZ` returns 405.
        if (queryPassContainsMethodOverride(rawQuery)) {
            return QueryCheckResult.METHOD_OVERRIDE;
        }
        if (PaymosCheckoutUrl.hasMalformedPercentEscape(rawQuery)
                || PaymosRedactor.containsControlChar(rawQuery)
                || PaymosRedactor.containsUnpairedSurrogate(rawQuery)) {
            return QueryCheckResult.MALFORMED_OR_BOMB;
        }
        PaymosCheckoutUrl.MultiPassResult multi = PaymosCheckoutUrl.inspectMultiPass(rawQuery);
        if (multi.exceededMaxPasses()) {
            return QueryCheckResult.MALFORMED_OR_BOMB;
        }
        for (String pass : multi.passes()) {
            if (queryPassContainsMethodOverride(pass)) {
                return QueryCheckResult.METHOD_OVERRIDE;
            }
            if (PaymosCheckoutUrl.hasMalformedPercentEscape(pass)
                    || PaymosRedactor.containsControlChar(pass)
                    || PaymosRedactor.containsUnpairedSurrogate(pass)) {
                return QueryCheckResult.MALFORMED_OR_BOMB;
            }
        }
        return QueryCheckResult.OK;
    }

    private static boolean queryPassContainsMethodOverride(String queryPass) {
        for (String part : queryPass.split("[&;]", -1)) {
            int eq = part.indexOf('=');
            String name = (eq >= 0 ? part.substring(0, eq) : part).trim();
            if ("_method".equalsIgnoreCase(name)) {
                return true;
            }
        }
        return false;
    }

    private static FramingValidation validateFramingHeaders(
            Headers headers,
            int maxBodyBytes,
            QueryCheckResult queryCheck,
            String[] localSecrets
    ) {
        // Strict duplicate Host check (M-1)
        List<String> hosts = getHeaderValuesCaseInsensitive(headers, "host");
        if (hosts.size() > 1
                || (hosts.size() == 1 && (hosts.get(0) == null || hosts.get(0).isBlank() || hosts.get(0).indexOf(',') >= 0))) {
            return new FramingValidation(null, PaymosProblemDetails.localError(
                    400, "validation", "Bad Request", "Invalid or duplicate Host header.", localSecrets));
        }

        List<String> contentLengths = getHeaderValuesCaseInsensitive(headers, "content-length");
        List<String> transferEncodings = getHeaderValuesCaseInsensitive(headers, "transfer-encoding");
        List<String> contentEncodings = getHeaderValuesCaseInsensitive(headers, "content-encoding");

        if (!contentLengths.isEmpty() && !transferEncodings.isEmpty()) {
            return new FramingValidation(null, PaymosProblemDetails.localError(
                    400,
                    "validation",
                    "Bad Request",
                    "Conflicting Content-Length and Transfer-Encoding headers are not permitted.",
                    localSecrets
            ));
        }

        if (!transferEncodings.isEmpty()) {
            if (transferEncodings.size() > 1) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        400,
                        "validation",
                        "Bad Request",
                        "Multiple Transfer-Encoding headers are not permitted.",
                        localSecrets
                ));
            }
            String te = transferEncodings.get(0);
            if (te == null || !"chunked".equalsIgnoreCase(te.trim())) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        400,
                        "validation",
                        "Bad Request",
                        "Only single 'chunked' Transfer-Encoding is permitted.",
                        localSecrets
                ));
            }
        }

        Long declaredLength = null;
        if (!contentLengths.isEmpty()) {
            // M-1: Reject duplicate identical or comma-separated Content-Length headers with 400.
            if (contentLengths.size() > 1) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        400, "validation", "Bad Request", "Multiple Content-Length headers are not permitted.", localSecrets));
            }
            String rawVal = contentLengths.get(0);
            if (rawVal == null || rawVal.indexOf(',') >= 0) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        400, "validation", "Bad Request", "Malformed or comma-separated Content-Length header.", localSecrets));
            }
            String trimmed = rawVal.trim();
            if (trimmed.isEmpty() || !isAsciiDigitsOnly(trimmed)) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        400, "validation", "Bad Request", "Malformed Content-Length header.", localSecrets));
            }
            final long parsed;
            try {
                parsed = Long.parseLong(trimmed);
            } catch (NumberFormatException ex) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        400, "validation", "Bad Request", "Malformed Content-Length header.", localSecrets));
            }
            if (parsed < 0L) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        400, "validation", "Bad Request", "Invalid Content-Length header.", localSecrets));
            }
            if (parsed > maxBodyBytes) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        413,
                        "payload_too_large",
                        "Payload Too Large",
                        "Webhook request body exceeds the configured byte limit.",
                        localSecrets
                ));
            }
            declaredLength = parsed;
        }

        // Strict Content-Encoding: reject duplicates/comma-lists with 400 (M-1) and non-identity with 415
        if (contentEncodings.size() > 1) {
            return new FramingValidation(null, PaymosProblemDetails.localError(
                    400, "validation", "Bad Request", "Duplicate Content-Encoding headers are not permitted.", localSecrets));
        }
        if (contentEncodings.size() == 1) {
            String ce = contentEncodings.get(0);
            if (ce != null && ce.indexOf(',') >= 0) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        400, "validation", "Bad Request", "Multiple Content-Encoding values are not permitted.", localSecrets));
            }
            if (ce == null || !"identity".equalsIgnoreCase(ce.trim())) {
                return new FramingValidation(null, PaymosProblemDetails.localError(
                        415,
                        "unsupported_media_type",
                        "Unsupported Media Type",
                        "Compressed or non-identity Content-Encoding is not permitted on webhook deliveries.",
                        localSecrets
                ));
            }
        }

        if (queryCheck == QueryCheckResult.MALFORMED_OR_BOMB) {
            return new FramingValidation(null, PaymosProblemDetails.localError(
                    400,
                    "validation",
                    "Bad Request",
                    "Webhook query string contains malformed, control, or deeply nested percent-encoding.",
                    localSecrets
            ));
        }

        return new FramingValidation(declaredLength, null);
    }

    private static PaymosProblemDetails validateContentTypeHeader(Headers headers, String[] localSecrets) {
        List<String> contentTypes = getHeaderValuesCaseInsensitive(headers, "content-type");
        if (contentTypes.size() != 1 || contentTypes.get(0) == null || contentTypes.get(0).isBlank()) {
            return PaymosProblemDetails.localError(
                    415,
                    "unsupported_media_type",
                    "Unsupported Media Type",
                    "Webhook deliveries must specify Content-Type: application/json.",
                    localSecrets
            );
        }
        String ct = contentTypes.get(0).trim();
        String[] parts = ct.split(";", -1);
        if (!"application/json".equalsIgnoreCase(parts[0].trim())) {
            return PaymosProblemDetails.localError(
                    415,
                    "unsupported_media_type",
                    "Unsupported Media Type",
                    "Webhook deliveries must use Content-Type: application/json.",
                    localSecrets
            );
        }
        boolean sawCharset = false;
        for (int i = 1; i < parts.length; i++) {
            String param = parts[i].trim();
            if (param.isEmpty()) {
                return PaymosProblemDetails.localError(
                        415,
                        "unsupported_media_type",
                        "Unsupported Media Type",
                        "Malformed empty Content-Type parameter.",
                        localSecrets
                );
            }
            int eq = param.indexOf('=');
            if (eq <= 0) {
                return PaymosProblemDetails.localError(
                        415,
                        "unsupported_media_type",
                        "Unsupported Media Type",
                        "Malformed Content-Type parameter.",
                        localSecrets
                );
            }
            String paramName = param.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String paramVal = param.substring(eq + 1).trim();
            if (paramVal.length() >= 2 && paramVal.startsWith("\"") && paramVal.endsWith("\"")) {
                paramVal = paramVal.substring(1, paramVal.length() - 1).trim();
            }
            if (!"charset".equals(paramName)) {
                return PaymosProblemDetails.localError(
                        415,
                        "unsupported_media_type",
                        "Unsupported Media Type",
                        "Unsupported Content-Type parameter; only charset=utf-8 is permitted.",
                        localSecrets
                );
            }
            if (sawCharset) {
                return PaymosProblemDetails.localError(
                        415,
                        "unsupported_media_type",
                        "Unsupported Media Type",
                        "Duplicate charset parameter in Content-Type header.",
                        localSecrets
                );
            }
            sawCharset = true;
            if (!"utf-8".equalsIgnoreCase(paramVal)) {
                return PaymosProblemDetails.localError(
                        415,
                        "unsupported_media_type",
                        "Unsupported Media Type",
                        "Only UTF-8 charset is permitted for application/json webhook deliveries.",
                        localSecrets
                );
            }
        }
        return null;
    }

    private static List<String> getHeaderValuesCaseInsensitive(Headers headers, String lowerName) {
        if (headers == null || headers.isEmpty()) {
            return List.of();
        }
        List<String> result = null;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() != null && lowerName.equals(entry.getKey().toLowerCase(Locale.ROOT))) {
                List<String> vals = entry.getValue();
                if (vals != null && !vals.isEmpty()) {
                    if (result == null) {
                        result = new java.util.ArrayList<>(vals);
                    } else {
                        result.addAll(vals);
                    }
                }
            }
        }
        return result == null ? List.of() : result;
    }

    private static boolean isAsciiDigitsOnly(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean withinHeaderBounds(Headers headers) {
        if (headers == null) {
            return true;
        }
        int count = 0;
        int totalBytes = 0;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            String key = entry.getKey();
            int keyBytes = key == null ? 0 : key.getBytes(StandardCharsets.UTF_8).length;
            List<String> values = entry.getValue();
            if (values == null || values.isEmpty()) {
                count++;
                totalBytes += keyBytes + 4;
                if (count > MAX_HEADER_COUNT || totalBytes > MAX_TOTAL_HEADER_BYTES) {
                    return false;
                }
                continue;
            }
            for (String v : values) {
                count++;
                int valBytes = v == null ? 0 : v.getBytes(StandardCharsets.UTF_8).length;
                totalBytes += keyBytes + valBytes + 4;
                if (count > MAX_HEADER_COUNT || totalBytes > MAX_TOTAL_HEADER_BYTES) {
                    return false;
                }
            }
        }
        return true;
    }

    private record BodyReadOutcome(byte[] bytes, boolean tooLarge, boolean timedOut, boolean truncated) {
    }

    private static BodyReadOutcome readBoundedBodyWithDeadline(
            HttpExchange exchange,
            int maxBytes,
            int readTimeoutMs,
            Long declaredContentLength,
            ScheduledExecutorService watchdog
    ) throws IOException {
        Thread workerThread = Thread.currentThread();
        AtomicBoolean readActive = new AtomicBoolean(true);
        AtomicBoolean timedOut = new AtomicBoolean(false);
        ScheduledFuture<?> timeoutTask = null;
        if (watchdog != null && !watchdog.isShutdown()) {
            // H-6: Non-blocking abort ONLY — never write to HttpExchange on the single watchdog thread.
            timeoutTask = watchdog.schedule(() -> {
                if (readActive.compareAndSet(true, false)) {
                    timedOut.set(true);
                    workerThread.interrupt();
                }
            }, readTimeoutMs, TimeUnit.MILLISECONDS);
        }

        InputStream in = exchange.getRequestBody();
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(readTimeoutMs);
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBytes, 4096));
        byte[] buf = new byte[4096];
        int total = 0;
        try {
            int n;
            while ((n = in.read(buf)) != -1) {
                if (timedOut.get() || System.nanoTime() > deadlineNanos) {
                    readActive.set(false);
                    timedOut.set(true);
                    return new BodyReadOutcome(null, false, true, false);
                }
                if (n == 0) {
                    continue;
                }
                if (total + n > maxBytes) {
                    if (!readActive.compareAndSet(true, false)) {
                        return new BodyReadOutcome(null, false, true, false);
                    }
                    return new BodyReadOutcome(null, true, false, false);
                }
                out.write(buf, 0, n);
                total += n;
            }
            if (!readActive.compareAndSet(true, false)) {
                return new BodyReadOutcome(null, false, true, false);
            }
            if (declaredContentLength != null && total != declaredContentLength.longValue()) {
                return new BodyReadOutcome(null, false, false, true);
            }
            return new BodyReadOutcome(out.toByteArray(), false, false, false);
        } catch (IOException ex) {
            readActive.set(false);
            if (timedOut.get()) {
                return new BodyReadOutcome(null, false, true, false);
            }
            if ((declaredContentLength != null && total < declaredContentLength.longValue())
                    || (ex.getMessage() != null && ex.getMessage().toLowerCase(Locale.ROOT).contains("eof"))) {
                return new BodyReadOutcome(null, false, false, true);
            }
            throw ex;
        } finally {
            readActive.set(false);
            if (timeoutTask != null) {
                timeoutTask.cancel(false);
            }
            if (timedOut.get()) {
                Thread.interrupted();
            }
        }
    }

    private static PaymosProblemDetails mapVerificationFailure(
            PaymosWebhookVerifier.FailureReason reason,
            String[] localSecrets
    ) {
        if (reason == null) {
            return PaymosProblemDetails.localError(
                    401, "authentication", "Authentication Failed", "Webhook signature verification failed.", localSecrets);
        }
        return switch (reason) {
            case PAYLOAD_TOO_LARGE -> PaymosProblemDetails.localError(
                    413,
                    "payload_too_large",
                    "Payload Too Large",
                    "Webhook request body exceeds the configured byte limit.",
                    localSecrets
            );
            case FORBIDDEN_HEADER_ALIAS -> PaymosProblemDetails.localError(
                    401,
                    "forbidden_signature_header",
                    "Authentication Failed",
                    "Only the canonical X-Webhook-Signature header is permitted.",
                    localSecrets
            );
            case MALFORMED_HEADER -> PaymosProblemDetails.localError(
                    401,
                    "invalid_signature_header",
                    "Authentication Failed",
                    "Missing or malformed X-Webhook-Signature header.",
                    localSecrets
            );
            case TIMESTAMP_SKEW -> PaymosProblemDetails.localError(
                    401,
                    "timestamp_out_of_range",
                    "Authentication Failed",
                    "Webhook signature timestamp is outside the configured replay tolerance window.",
                    localSecrets
            );
            case SIGNATURE_MISMATCH -> PaymosProblemDetails.localError(
                    401,
                    "invalid_signature",
                    "Authentication Failed",
                    "Webhook HMAC-SHA256 signature verification failed.",
                    localSecrets
            );
            case INVALID_ENVELOPE, INVALID_PAYLOAD, DOMAIN_VIOLATION -> PaymosProblemDetails.localError(
                    400,
                    "invalid_webhook_payload",
                    "Bad Request",
                    "Webhook payload is missing or not a valid Paymos event envelope.",
                    localSecrets
            );
            default -> PaymosProblemDetails.localError(
                    500,
                    "server",
                    "Server Error",
                    "Webhook verification configuration error.",
                    localSecrets
            );
        };
    }

    private static void sendJsonAck(HttpExchange exchange, Map<String, Object> ack) throws IOException {
        byte[] responseBytes = PaymosJson.stringify(ack).getBytes(StandardCharsets.UTF_8);
        Headers respHeaders = exchange.getResponseHeaders();
        respHeaders.set("Content-Type", "application/json; charset=utf-8");
        respHeaders.set("X-Content-Type-Options", PaymosProblemDetails.HEADER_X_CONTENT_TYPE_OPTIONS_VALUE);
        respHeaders.set("Cache-Control", PaymosProblemDetails.HEADER_CACHE_CONTROL_VALUE);
        exchange.sendResponseHeaders(200, responseBytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(responseBytes);
        }
    }

    private static void sendProblem(
            HttpExchange exchange,
            PaymosProblemDetails problem,
            Map<String, String> extraHeaders
    ) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        for (Map.Entry<String, String> entry : PaymosProblemDetails.responseHeaders().entrySet()) {
            headers.set(entry.getKey(), entry.getValue());
        }
        int status = problem.status();
        if (status == 400 || status == 404 || status == 405 || status == 408
                || status == 413 || status == 415 || status == 431 || status >= 500) {
            headers.set("Connection", "close");
        }
        if (extraHeaders != null) {
            for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                headers.set(entry.getKey(), entry.getValue());
            }
        }
        if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(status, -1L);
            return;
        }
        byte[] body = problem.toJson().getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private static void shutdownExecutor(ExecutorService executor) {
        if (executor != null) {
            executor.shutdownNow();
            try {
                executor.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
