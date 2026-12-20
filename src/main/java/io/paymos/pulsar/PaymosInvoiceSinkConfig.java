package io.paymos.pulsar;

import java.time.Duration;
import java.util.Map;
import org.apache.pulsar.io.core.SinkContext;

/**
 * Validated immutable configuration for {@link PaymosInvoiceSink}.
 *
 * <p>Requires a Payment API key ({@code pk_live_*} or {@code pk_test_*}) paired with an
 * environment-matching signing secret ({@code sk_live_*} or {@code sk_test_*}), and locks the
 * upstream API origin strictly to {@code https://api.paymos.io} unless {@code allowLoopbackHttp}
 * is explicitly set to boolean {@code true} for local loopback testing.
 */
public final class PaymosInvoiceSinkConfig {

    public static final String KEY_API_KEY = "apiKey";
    public static final String KEY_API_SECRET = "apiSecret";
    public static final String KEY_API_BASE_URL = "apiBaseUrl";
    public static final String KEY_ALLOW_LOOPBACK_HTTP = "allowLoopbackHttp";
    public static final String KEY_DEFAULT_PROJECT_ID = "defaultProjectId";
    public static final String KEY_DEFAULT_CANCEL_REASON = "defaultCancelReason";
    public static final String KEY_HTTP_TIMEOUT_MS = "httpTimeoutMs";
    public static final String KEY_HTTP_MAX_RETRIES = "httpMaxRetries";
    public static final String KEY_VERIFY_SERVER_TIME_ON_START = "verifyServerTimeOnStart";

    public static final String SECRET_NAME_API_SECRET = "paymosApiSecret";
    public static final String SECRET_NAME_API_KEY = "paymosApiKey";

    public static final int DEFAULT_HTTP_TIMEOUT_MS = 10_000;
    public static final int DEFAULT_HTTP_MAX_RETRIES = PaymosApiClient.DEFAULT_MAX_RETRIES;

    private final String apiKey;
    private final String apiSecret;
    private final PaymosRedactor.KeyMetadata keyMetadata;
    private final String apiBaseUrl;
    private final boolean allowLoopbackHttp;
    private final String defaultProjectId;
    private final String defaultCancelReason;
    private final Duration httpTimeout;
    private final int httpMaxRetries;
    private final boolean verifyServerTimeOnStart;

    private PaymosInvoiceSinkConfig(
            String apiKey,
            String apiSecret,
            PaymosRedactor.KeyMetadata keyMetadata,
            String apiBaseUrl,
            boolean allowLoopbackHttp,
            String defaultProjectId,
            String defaultCancelReason,
            Duration httpTimeout,
            int httpMaxRetries,
            boolean verifyServerTimeOnStart
    ) {
        this.apiKey = apiKey;
        this.apiSecret = apiSecret;
        this.keyMetadata = keyMetadata;
        this.apiBaseUrl = apiBaseUrl;
        this.allowLoopbackHttp = allowLoopbackHttp;
        this.defaultProjectId = defaultProjectId;
        this.defaultCancelReason = defaultCancelReason;
        this.httpTimeout = httpTimeout;
        this.httpMaxRetries = httpMaxRetries;
        this.verifyServerTimeOnStart = verifyServerTimeOnStart;
    }

    /** Parses and validates configuration from Pulsar IO config map and optional {@link SinkContext}. */
    public static PaymosInvoiceSinkConfig load(Map<String, Object> config, SinkContext context) {
        Map<String, Object> map = config == null ? Map.of() : config;

        String apiKey = readOptionalSecret(map, KEY_API_KEY, context, SECRET_NAME_API_KEY);
        String apiSecret = readOptionalSecret(map, KEY_API_SECRET, context, SECRET_NAME_API_SECRET);
        PaymosRedactor.KeyMetadata meta = PaymosRedactor.validateCredentialPair(apiKey, apiSecret);
        if (meta.role() != PaymosRedactor.KeyRole.PAYMENT) {
            throw new IllegalArgumentException(
                    "PaymosInvoiceSink requires a Payment API key (pk_live_* or pk_test_*); Payout keys (rk_*) are rejected.");
        }

        boolean allowLoopback = readStrictBoolean(map, KEY_ALLOW_LOOPBACK_HTTP, false);
        String rawBaseUrl = readString(map, KEY_API_BASE_URL, PaymosCatalog.API_BASE_URL);
        String validatedBaseUrl = PaymosCheckoutUrl.validateApiBaseUrl(rawBaseUrl, allowLoopback);

        String defaultProject = readOptionalString(map, KEY_DEFAULT_PROJECT_ID);
        if (defaultProject != null) {
            defaultProject = PaymosCheckoutUrl.validateProjectId(defaultProject);
        }

        String defaultReason = readOptionalString(map, KEY_DEFAULT_CANCEL_REASON);
        if (defaultReason != null) {
            defaultReason = PaymosApiClient.validateCancelReason(defaultReason);
        }

        int timeoutMs = readInt(map, KEY_HTTP_TIMEOUT_MS, DEFAULT_HTTP_TIMEOUT_MS, 500, 60_000);
        int maxRetries = readInt(map, KEY_HTTP_MAX_RETRIES, DEFAULT_HTTP_MAX_RETRIES, 0, 5);
        boolean verifyTime = readStrictBoolean(map, KEY_VERIFY_SERVER_TIME_ON_START, false);

        return new PaymosInvoiceSinkConfig(
                apiKey,
                apiSecret,
                meta,
                validatedBaseUrl,
                allowLoopback,
                defaultProject,
                defaultReason,
                Duration.ofMillis(timeoutMs),
                maxRetries,
                verifyTime
        );
    }

    public String apiKey() {
        return apiKey;
    }

    public String apiSecret() {
        return apiSecret;
    }

    public PaymosRedactor.KeyMetadata keyMetadata() {
        return keyMetadata;
    }

    public String apiBaseUrl() {
        return apiBaseUrl;
    }

    public boolean allowLoopbackHttp() {
        return allowLoopbackHttp;
    }

    public String defaultProjectId() {
        return defaultProjectId;
    }

    public String defaultCancelReason() {
        return defaultCancelReason;
    }

    public Duration httpTimeout() {
        return httpTimeout;
    }

    public int httpMaxRetries() {
        return httpMaxRetries;
    }

    public boolean verifyServerTimeOnStart() {
        return verifyServerTimeOnStart;
    }

    @Override
    public String toString() {
        return "PaymosInvoiceSinkConfig[apiKey=" + keyMetadata.maskedKey()
                + ", apiSecret=" + PaymosRedactor.maskKey(apiSecret)
                + ", environment=" + keyMetadata.environment().displayName()
                + ", apiBaseUrl=" + apiBaseUrl
                + ", allowLoopbackHttp=" + allowLoopbackHttp
                + ", defaultProjectId=" + (defaultProjectId == null ? "(none)" : defaultProjectId)
                + ", httpTimeoutMs=" + httpTimeout.toMillis()
                + ", httpMaxRetries=" + httpMaxRetries + "]";
    }

    private static String readOptionalSecret(
            Map<String, Object> map,
            String key,
            SinkContext context,
            String secretName
    ) {
        Object val = map.get(key);
        if (val instanceof String s && !s.isEmpty()) {
            return s;
        }
        if (val != null && !(val instanceof String)) {
            throw new IllegalArgumentException("Configuration key '" + key + "' must be a string.");
        }
        if (context != null) {
            try {
                String fromProvider = context.getSecret(secretName);
                if (fromProvider != null && !fromProvider.isEmpty()) {
                    return fromProvider;
                }
            } catch (RuntimeException ignored) {
                // Secrets provider optional in tests/localrun
            }
        }
        return null;
    }

    private static String readString(Map<String, Object> map, String key, String defaultValue) {
        Object val = map.get(key);
        if (val == null) {
            return defaultValue;
        }
        if (val instanceof String s) {
            return s;
        }
        throw new IllegalArgumentException("Configuration key '" + key + "' must be a string.");
    }

    private static String readOptionalString(Map<String, Object> map, String key) {
        Object val = map.get(key);
        if (val == null) {
            return null;
        }
        if (val instanceof String s) {
            if (PaymosRedactor.containsControlChar(s) || PaymosRedactor.containsUnpairedSurrogate(s)) {
                throw new IllegalArgumentException(
                        "Configuration key '" + key + "' must not contain control characters or unpaired surrogates.");
            }
            return s.isBlank() ? null : s;
        }
        throw new IllegalArgumentException("Configuration key '" + key + "' must be a string.");
    }

    private static boolean readStrictBoolean(Map<String, Object> map, String key, boolean defaultValue) {
        Object val = map.get(key);
        if (val == null) {
            return defaultValue;
        }
        if (val instanceof Boolean b) {
            return b;
        }
        throw new IllegalArgumentException("Configuration key '" + key + "' must be a strict boolean (true/false).");
    }

    private static int readInt(Map<String, Object> map, String key, int defaultValue, int min, int max) {
        return (int) PaymosWebhookSourceConfig.parseStrictIntegral(map.get(key), key, defaultValue, min, max);
    }
}
