package io.paymos.pulsar;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Locale;
import java.util.Map;
import org.apache.pulsar.io.core.SourceContext;

/**
 * Validated immutable configuration for {@link PaymosWebhookSource}.
 *
 * <p>Supports Pulsar Functions Secrets Provider lookup ({@code paymosWebhookSecret} and
 * {@code paymosSecondaryWebhookSecret}) as an alternative to inline YAML config entries.
 */
public final class PaymosWebhookSourceConfig {

    public static final String KEY_BIND_HOST = "bindHost";
    public static final String KEY_BIND_PORT = "bindPort";
    public static final String KEY_WEBHOOK_PATH = "webhookPath";
    public static final String KEY_WEBHOOK_SECRET = "webhookSecret";
    public static final String KEY_SECONDARY_WEBHOOK_SECRET = "secondaryWebhookSecret";
    public static final String KEY_TOLERANCE_SECONDS = "toleranceSeconds";
    public static final String KEY_MAX_BODY_BYTES = "maxBodyBytes";
    public static final String KEY_READ_TIMEOUT_MS = "readTimeoutMs";
    public static final String KEY_DEDUP_MAX_ENTRIES = "dedupMaxEntries";
    public static final String KEY_DEDUP_TTL_SECONDS = "dedupTtlSeconds";
    public static final String KEY_MAX_PENDING_RECORDS = "maxPendingRecords";
    public static final String KEY_EXPECTED_ENVIRONMENT = "expectedEnvironment";

    public static final String SECRET_NAME_PRIMARY = "paymosWebhookSecret";
    public static final String SECRET_NAME_SECONDARY = "paymosSecondaryWebhookSecret";

    public static final String DEFAULT_BIND_HOST = "127.0.0.1";
    public static final int DEFAULT_BIND_PORT = 8080;
    public static final String DEFAULT_WEBHOOK_PATH = "/webhooks/paymos";
    public static final long DEFAULT_TOLERANCE_SECONDS = PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    public static final int DEFAULT_MAX_BODY_BYTES = PaymosCatalog.DEFAULT_WEBHOOK_MAX_BODY_BYTES;
    public static final int DEFAULT_READ_TIMEOUT_MS = 5_000;
    public static final int DEFAULT_DEDUP_MAX_ENTRIES = 10_000;
    public static final long DEFAULT_DEDUP_TTL_SECONDS = 600L;
    public static final int DEFAULT_MAX_PENDING_RECORDS = 1_000;
    public static final int MAX_PENDING_RECORDS = 10_000;
    public static final String DEFAULT_EXPECTED_ENVIRONMENT = "any";

    private final String bindHost;
    private final int bindPort;
    private final String webhookPath;
    private final String webhookSecret;
    private final String secondaryWebhookSecret;
    private final long toleranceSeconds;
    private final int maxBodyBytes;
    private final int readTimeoutMs;
    private final int dedupMaxEntries;
    private final long dedupTtlSeconds;
    private final int maxPendingRecords;
    private final String expectedEnvironment;

    private PaymosWebhookSourceConfig(
            String bindHost,
            int bindPort,
            String webhookPath,
            String webhookSecret,
            String secondaryWebhookSecret,
            long toleranceSeconds,
            int maxBodyBytes,
            int readTimeoutMs,
            int dedupMaxEntries,
            long dedupTtlSeconds,
            int maxPendingRecords,
            String expectedEnvironment
    ) {
        this.bindHost = bindHost;
        this.bindPort = bindPort;
        this.webhookPath = webhookPath;
        this.webhookSecret = webhookSecret;
        this.secondaryWebhookSecret = secondaryWebhookSecret;
        this.toleranceSeconds = toleranceSeconds;
        this.maxBodyBytes = maxBodyBytes;
        this.readTimeoutMs = readTimeoutMs;
        this.dedupMaxEntries = dedupMaxEntries;
        this.dedupTtlSeconds = dedupTtlSeconds;
        this.maxPendingRecords = maxPendingRecords;
        this.expectedEnvironment = expectedEnvironment;
    }

    /** Parses and strictly validates configuration from Pulsar IO config map and optional {@link SourceContext}. */
    public static PaymosWebhookSourceConfig load(Map<String, Object> config, SourceContext context) {
        Map<String, Object> map = config == null ? Map.of() : config;

        String host = readString(map, KEY_BIND_HOST, DEFAULT_BIND_HOST);
        if (PaymosRedactor.containsWhitespaceOrControl(host)
                || PaymosRedactor.containsUnpairedSurrogate(host)
                || host.isBlank()
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(host)
                || !isValidBindHost(host)) {
            throw new IllegalArgumentException(
                    "bindHost must be a valid non-blank ASCII hostname or IP address without URI delimiters.");
        }

        int port = readInt(map, KEY_BIND_PORT, DEFAULT_BIND_PORT, 0, 65535);

        String path = readString(map, KEY_WEBHOOK_PATH, DEFAULT_WEBHOOK_PATH);
        String validatedPath = PaymosCheckoutUrl.validateApiPath(path);

        String primary = readOptionalSecret(map, KEY_WEBHOOK_SECRET, context, SECRET_NAME_PRIMARY);
        if (!PaymosWebhookVerifier.isValidSecret(primary)) {
            throw new IllegalArgumentException(
                    "webhookSecret (or Pulsar secret '" + SECRET_NAME_PRIMARY
                            + "') must be a valid lowercase whsec_* webhook signing secret.");
        }

        String secondary = readOptionalSecret(map, KEY_SECONDARY_WEBHOOK_SECRET, context, SECRET_NAME_SECONDARY);
        if (secondary != null && !secondary.isEmpty()) {
            if (!PaymosWebhookVerifier.isValidSecret(secondary)) {
                throw new IllegalArgumentException(
                        "secondaryWebhookSecret must be omitted or a valid lowercase whsec_* webhook signing secret.");
            }
        } else {
            secondary = null;
        }

        long tolerance = readLong(
                map,
                KEY_TOLERANCE_SECONDS,
                DEFAULT_TOLERANCE_SECONDS,
                PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS,
                PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS
        );
        int maxBody = readInt(
                map,
                KEY_MAX_BODY_BYTES,
                DEFAULT_MAX_BODY_BYTES,
                1024,
                PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES
        );
        int readTimeout = readInt(map, KEY_READ_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS, 200, 30_000);
        int dedupMax = readInt(map, KEY_DEDUP_MAX_ENTRIES, DEFAULT_DEDUP_MAX_ENTRIES, 16, 100_000);
        long dedupTtl = readLong(map, KEY_DEDUP_TTL_SECONDS, DEFAULT_DEDUP_TTL_SECONDS, 1L, 86_400L);
        int maxPending = readInt(map, KEY_MAX_PENDING_RECORDS, DEFAULT_MAX_PENDING_RECORDS, 1, MAX_PENDING_RECORDS);

        String rawEnv = readString(map, KEY_EXPECTED_ENVIRONMENT, DEFAULT_EXPECTED_ENVIRONMENT);
        if (PaymosRedactor.containsControlChar(rawEnv) || PaymosRedactor.containsUnpairedSurrogate(rawEnv)) {
            throw new IllegalArgumentException("expectedEnvironment must not contain control characters.");
        }
        String env = rawEnv.trim().toLowerCase(Locale.ROOT);
        if (!"any".equals(env) && !"live".equals(env) && !"sandbox".equals(env)) {
            throw new IllegalArgumentException("expectedEnvironment must be 'any', 'live', or 'sandbox'.");
        }

        return new PaymosWebhookSourceConfig(
                host,
                port,
                validatedPath,
                primary,
                secondary,
                tolerance,
                maxBody,
                readTimeout,
                dedupMax,
                dedupTtl,
                maxPending,
                env
        );
    }

    public String bindHost() {
        return bindHost;
    }

    public int bindPort() {
        return bindPort;
    }

    public String webhookPath() {
        return webhookPath;
    }

    public String webhookSecret() {
        return webhookSecret;
    }

    public String secondaryWebhookSecret() {
        return secondaryWebhookSecret;
    }

    public long toleranceSeconds() {
        return toleranceSeconds;
    }

    public int maxBodyBytes() {
        return maxBodyBytes;
    }

    public int readTimeoutMs() {
        return readTimeoutMs;
    }

    public int dedupMaxEntries() {
        return dedupMaxEntries;
    }

    public long dedupTtlSeconds() {
        return dedupTtlSeconds;
    }

    public int maxPendingRecords() {
        return maxPendingRecords;
    }

    public String expectedEnvironment() {
        return expectedEnvironment;
    }

    @Override
    public String toString() {
        return "PaymosWebhookSourceConfig[bindHost=" + bindHost
                + ", bindPort=" + bindPort
                + ", webhookPath=" + webhookPath
                + ", webhookSecret=" + PaymosRedactor.maskKey(webhookSecret)
                + ", secondaryWebhookSecret=" + (secondaryWebhookSecret == null ? "(none)" : PaymosRedactor.maskKey(secondaryWebhookSecret))
                + ", toleranceSeconds=" + toleranceSeconds
                + ", maxBodyBytes=" + maxBodyBytes
                + ", readTimeoutMs=" + readTimeoutMs
                + ", dedupMaxEntries=" + dedupMaxEntries
                + ", dedupTtlSeconds=" + dedupTtlSeconds
                + ", maxPendingRecords=" + maxPendingRecords
                + ", expectedEnvironment=" + expectedEnvironment + "]";
    }

    private static String readOptionalSecret(
            Map<String, Object> map,
            String key,
            SourceContext context,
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
                // Secrets provider unavailable in localrun/tests without secret backend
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

    private static boolean isValidBindHost(String host) {
        if (host.length() > 255) {
            return false;
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean allowed = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '-' || c == ':' || c == '[' || c == ']';
            if (!allowed) {
                return false;
            }
        }
        return true;
    }

    private static int readInt(Map<String, Object> map, String key, int defaultValue, int min, int max) {
        long parsed = parseStrictIntegral(map.get(key), key, defaultValue, min, max);
        return (int) parsed;
    }

    private static long readLong(Map<String, Object> map, String key, long defaultValue, long min, long max) {
        return parseStrictIntegral(map.get(key), key, defaultValue, min, max);
    }

    static long parseStrictIntegral(Object val, String key, long defaultValue, long min, long max) {
        if (val == null) {
            return defaultValue;
        }
        final long parsed;
        if (val instanceof Integer i) {
            parsed = i.longValue();
        } else if (val instanceof Long l) {
            parsed = l;
        } else if (val instanceof Short s) {
            parsed = s.longValue();
        } else if (val instanceof Byte b) {
            parsed = b.longValue();
        } else if (val instanceof BigInteger bi) {
            if (bi.compareTo(BigInteger.valueOf(min)) < 0 || bi.compareTo(BigInteger.valueOf(max)) > 0) {
                throw new IllegalArgumentException(
                        "Configuration key '" + key + "' must be between " + min + " and " + max + ".");
            }
            return bi.longValueExact();
        } else if (val instanceof BigDecimal bd) {
            if (bd.stripTrailingZeros().scale() > 0) {
                throw new IllegalArgumentException("Configuration key '" + key + "' must be an exact integer.");
            }
            BigInteger bi = bd.toBigIntegerExact();
            if (bi.compareTo(BigInteger.valueOf(min)) < 0 || bi.compareTo(BigInteger.valueOf(max)) > 0) {
                throw new IllegalArgumentException(
                        "Configuration key '" + key + "' must be between " + min + " and " + max + ".");
            }
            return bi.longValueExact();
        } else if (val instanceof String s) {
            if (s.isEmpty() || s.length() > 19 || !isPureAsciiDigits(s)) {
                throw new IllegalArgumentException(
                        "Configuration key '" + key + "' must be an exact non-negative integer.");
            }
            try {
                parsed = Long.parseLong(s);
            } catch (NumberFormatException ex) {
                throw new IllegalArgumentException("Configuration key '" + key + "' must be an exact integer.");
            }
        } else {
            throw new IllegalArgumentException("Configuration key '" + key + "' must be an exact integer.");
        }
        if (parsed < min || parsed > max) {
            throw new IllegalArgumentException(
                    "Configuration key '" + key + "' must be between " + min + " and " + max + ".");
        }
        return parsed;
    }

    private static boolean isPureAsciiDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
