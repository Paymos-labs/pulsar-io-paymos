package io.paymos.pulsar;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strictly O(N) linear-time, O(1)-RAM fail-closed secret redactor, API credential validator,
 * key masker, safe truncation helper, and ECMA-48 ANSI/C1 control-character scrubber.
 *
 * <p>Implements a single-pass Optional-CSI Shift-Or bitmask NFA over all 15 canonical built-in
 * prefixes ({@code HMAC-SHA256}, {@code Bearer}, {@code Basic}, {@code Token}, {@code pk_live_},
 * {@code pk_test_}, {@code rk_live_}, {@code rk_test_}, {@code sk_live_}, {@code sk_test_},
 * {@code rs_live_}, {@code rs_test_}, {@code whsec_}, {@code wgt_}, {@code v1}), paired with
 * an O(N) multi-pass escape decoder (up to {@value #MAX_DECODE_PASSES} passes, fail-closed on
 * deeper nesting), monotonic O(N) control-string watermarks, O(N) Aho-Corasick + Optional-CSI
 * explicit secret matching, RFC 9110 challenge parameter preservation, and zero-leak
 * {@link #maskKey(String)} behavior.
 */
public final class PaymosRedactor {

    /** Canonical redaction replacement marker. */
    public static final String REDACTED = "[REDACTED]";

    /** Minimum code-point length for explicit caller secrets to avoid corrupting short prose. */
    public static final int MIN_EXPLICIT_SECRET_LENGTH = 6;

    /** Maximum permitted length for API keys, API secrets, and webhook signing secrets. */
    public static final int MAX_CREDENTIAL_LENGTH = 256;

    /** Maximum bounded escape-decoding passes before failing closed on nested evasion. */
    public static final int MAX_DECODE_PASSES = 6;

    private static final int MAX_CHALLENGE_PARAM_LEN = 17; // "error_description".length()
    private static final int MAX_CHALLENGE_VALUE_LEN = 128;
    private static final int MAX_EXPLICIT_CSI_PATTERN_LEN = 2048;
    private static final int MAX_NF_INTERMEDIATES = 16;
    private static final int MAX_DERIVED_VIEW_CPS = 24_000_000;
    private static final int REPLACEMENT_CHAR = 0xFFFD;

    private static final int CS_NONE = 0;
    private static final int CS_OSC = 1 << 0; // \x1b] / 0x9D
    private static final int CS_DCS = 1 << 1; // \x1bP / 0x90
    private static final int CS_SOS = 1 << 2; // \x1bX / 0x98
    private static final int CS_PM = 1 << 3;  // \x1b^ / 0x9E
    private static final int CS_APC = 1 << 4; // \x1b_ / 0x9F
    private static final int[] ALL_CS_KINDS = {CS_OSC, CS_DCS, CS_SOS, CS_PM, CS_APC};

    private static final int PAT_CRED = 0;
    private static final int PAT_AUTH = 1;
    private static final int PAT_V1 = 2;

    private static final int TOK_NORMAL = 0;
    private static final int TOK_SKIP = 1;
    private static final int TOK_OPTIONAL = 2;

    private static final int QUOTE_RAW = 0;
    private static final int QUOTE_DECODED = 1;
    private static final int QUOTE_ESCAPED = 2;

    private static final String REDACTED_UPPER = REDACTED.toUpperCase(Locale.ROOT);
    private static final int[] REDACTED_CPS = REDACTED.codePoints().toArray();

    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("\\A(?:pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9_-]+\\z");
    private static final Pattern API_SECRET_PATTERN =
            Pattern.compile("\\A(?:sk_live_|sk_test_)[\\x21-\\x7E]+\\z");

    private static final String[] CREDENTIAL_PREFIXES = {
            "pk_live_", "pk_test_",
            "rk_live_", "rk_test_",
            "sk_live_", "sk_test_",
            "rs_live_", "rs_test_",
            "whsec_", "wgt_"
    };

    private static final String[] SHORT_ANCHORED_PREFIXES = {
            "pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_"
    };

    private static final Set<String> AUTH_PROSE_STOPWORDS = Set.of(
            "authentication", "authorization", "basic", "bearer",
            "credentials", "credential", "token", "tokens",
            "header", "headers", "scheme", "signature",
            "signing", "secret", "verification", "digest",
            "validation", "setup", "mode", "access",
            "auth", "request", "payload", "mismatch",
            "missing", "invalid", "required", "failed",
            "error", "paymos", "expired", "expiration",
            "revoked", "refreshed", "format", "type",
            "prefix", "length", "status", "exceeds"
    );

    private static final Set<String> CHALLENGE_PARAM_NAMES = Set.of(
            "realm", "charset", "error", "error_description", "error_uri", "scope"
    );

    private static final int NUM_SHIFT_OR_PATTERNS = 15;
    private static final ShiftOrPattern[] SHIFT_OR_PATTERNS = buildShiftOrPatterns();
    private static final int[] START_PAT_MASK = buildStartPatMask(SHIFT_OR_PATTERNS);
    private static final int[] ANY_PAT_MASK = buildAnyPatMask(SHIFT_OR_PATTERNS);

    private PaymosRedactor() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        /** Payment API key ({@code pk_live_*} or {@code pk_test_*}). */
        PAYMENT("Payment"),
        /** Payout API key ({@code rk_live_*} or {@code rk_test_*}). */
        PAYOUT("Payout");

        private final String displayName;

        KeyRole(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Paymos environment determined purely by credential prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        /** Production mainnet environment ({@code *_live_*}). */
        LIVE("Live"),
        /** Sandbox test environment ({@code *_test_*}). */
        SANDBOX("Sandbox");

        private final String displayName;

        KeyEnvironment(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Validated metadata parsed from a Paymos Merchant API key. */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
        public boolean isSandbox() {
            return environment == KeyEnvironment.SANDBOX;
        }
    }

    private static final class ShiftOrPattern {
        final int kind;
        final String scheme;
        final int length;
        final int acceptBit;
        final int[] charMask = new int[128];

        ShiftOrPattern(String text, int kind, String scheme) {
            this.kind = kind;
            this.scheme = scheme;
            this.length = text.length();
            this.acceptBit = 1 << (this.length - 1);
            for (int pos = 0; pos < this.length; pos++) {
                this.charMask[text.charAt(pos)] |= (1 << pos);
            }
        }
    }

    private static ShiftOrPattern[] buildShiftOrPatterns() {
        return new ShiftOrPattern[]{
                new ShiftOrPattern("pk_live_", PAT_CRED, ""),
                new ShiftOrPattern("pk_test_", PAT_CRED, ""),
                new ShiftOrPattern("rk_live_", PAT_CRED, ""),
                new ShiftOrPattern("rk_test_", PAT_CRED, ""),
                new ShiftOrPattern("sk_live_", PAT_CRED, ""),
                new ShiftOrPattern("sk_test_", PAT_CRED, ""),
                new ShiftOrPattern("rs_live_", PAT_CRED, ""),
                new ShiftOrPattern("rs_test_", PAT_CRED, ""),
                new ShiftOrPattern("whsec_", PAT_CRED, ""),
                new ShiftOrPattern("wgt_", PAT_CRED, ""),
                new ShiftOrPattern("hmac-sha256", PAT_AUTH, "hmac"),
                new ShiftOrPattern("bearer", PAT_AUTH, "bearer"),
                new ShiftOrPattern("basic", PAT_AUTH, "basic"),
                new ShiftOrPattern("token", PAT_AUTH, "token"),
                new ShiftOrPattern("v1", PAT_V1, "")
        };
    }

    private static int[] buildStartPatMask(ShiftOrPattern[] pats) {
        int[] table = new int[128];
        for (int p = 0; p < pats.length; p++) {
            int bit = 1 << p;
            for (int c = 0; c < 128; c++) {
                if ((pats[p].charMask[c] & 1) != 0) {
                    table[c] |= bit;
                }
            }
        }
        return table;
    }

    private static int[] buildAnyPatMask(ShiftOrPattern[] pats) {
        int[] table = new int[128];
        for (int p = 0; p < pats.length; p++) {
            int bit = 1 << p;
            for (int c = 0; c < 128; c++) {
                if (pats[p].charMask[c] != 0) {
                    table[c] |= bit;
                }
            }
        }
        return table;
    }

    private record MappedView(int[] cps, int[] origStarts, int[] origEnds, int[] bsLevel) {
    }

    private record Span(int start, int end) {
    }

    private static final class Watermark {
        int nextTerm = -1;
        int termEnd = -1;
    }

    private static final class NfToken {
        int kind;
        int emitCp;
        int spanStart;
        int spanEnd;
        int nextI;
        int prevQuoteHint;
        int allHexCsiLen;
        boolean parameterlessSgr;
    }

    private record QuoteFrame(int quote, int kind, int level) {
    }

    // -------------------------------------------------------------------------
    // Credential validation & masking
    // -------------------------------------------------------------------------

    /** Validates and classifies a Paymos Merchant API key using strict lowercase prefixes. */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)
                || containsUnpairedSurrogate(apiKey)
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(apiKey)
                || apiKey.indexOf(':') >= 0) {
            throw new IllegalArgumentException(
                    "API key must contain printable ASCII characters without ':', whitespace, or control characters.");
        }
        if (apiKey.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.");
        }
        if (apiKey.startsWith("rs_live_") || apiKey.startsWith("rs_test_")) {
            throw new IllegalArgumentException(
                    "Legacy rs_* prefixes are not valid Paymos Merchant API keys; use pk_* or rk_*.");
        }
        if (!API_KEY_PATTERN.matcher(apiKey).matches()) {
            throw new IllegalArgumentException(
                    "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_.");
        }
        if (apiKey.startsWith("pk_live_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("pk_test_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_live_")) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.SANDBOX, maskKey(apiKey));
    }

    /** Validates a Paymos Merchant API signing secret ({@code sk_live_*} or {@code sk_test_*}). */
    public static KeyEnvironment validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isEmpty()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiSecret)
                || containsUnpairedSurrogate(apiSecret)
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(apiSecret)) {
            throw new IllegalArgumentException(
                    "API secret must contain printable non-whitespace ASCII characters without control characters.");
        }
        if (apiSecret.startsWith("rs_live_") || apiSecret.startsWith("rs_test_") || apiSecret.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Signing secrets for both pk_* and rk_* keys must use strict sk_live_* or sk_test_* prefixes.");
        }
        if (!API_SECRET_PATTERN.matcher(apiSecret).matches()) {
            throw new IllegalArgumentException(
                    "API secret must use a strict lowercase prefix: sk_live_ or sk_test_.");
        }
        return apiSecret.startsWith("sk_live_") ? KeyEnvironment.LIVE : KeyEnvironment.SANDBOX;
    }

    /** Validates an API key and secret pair with matching Live/Sandbox environments. */
    public static KeyMetadata validateCredentialPair(String apiKey, String apiSecret) {
        KeyMetadata keyMeta = classifyApiKey(apiKey);
        KeyEnvironment secretEnv = validateApiSecret(apiSecret);
        if (keyMeta.environment() != secretEnv) {
            throw new IllegalArgumentException(
                    "API key and API secret environments must match (live with sk_live_, test with sk_test_).");
        }
        return keyMeta;
    }

    /**
     * Returns a log-safe masked representation of a Paymos credential (for example {@code pk_test_****}).
     * Unrecognized non-empty strings ALWAYS return {@code "****"} so arbitrary secrets never leak.
     */
    public static String maskKey(String key) {
        if (key == null || key.isBlank()) {
            return "(not configured)";
        }
        if (containsControlChar(key) || containsUnpairedSurrogate(key)) {
            return "(invalid)";
        }
        String scrubbed = scrubControlChars(key).trim();
        if (scrubbed.isEmpty()) {
            return "(not configured)";
        }
        for (String prefix : CREDENTIAL_PREFIXES) {
            if (startsWithAsciiCi(scrubbed, 0, prefix)) {
                return scrubbed.substring(0, prefix.length()) + "****";
            }
        }
        return "****";
    }

    /**
     * Returns {@code true} if {@code value} contains a separator-anchored Paymos credential prefix
     * ({@code pk_}, {@code rk_}, {@code sk_}, {@code rs_}, {@code whsec_}, {@code wgt_}).
     */
    public static boolean containsAnchoredSecretPrefix(String value) {
        if (value == null || value.length() < 3) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i <= len - 3; i++) {
            if (i > 0 && isAsciiAlnum(value.charAt(i - 1))) {
                continue;
            }
            char c = value.charAt(i);
            if (c != 'p' && c != 'P' && c != 'r' && c != 'R'
                    && c != 's' && c != 'S' && c != 'w' && c != 'W') {
                continue;
            }
            for (String pref : SHORT_ANCHORED_PREFIXES) {
                if (startsWithAsciiCi(value, i, pref)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains C0/DEL/C1 or Unicode line/paragraph controls. */
    public static boolean containsControlChar(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (isDisallowedControl(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains any unpaired UTF-16 surrogate. */
    public static boolean containsUnpairedSurrogate(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains whitespace or any disallowed control character. */
    public static boolean containsWhitespaceOrControl(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ' ' || isDisallowedControl(c) || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Strictly O(N) ECMA-48 ANSI / control-string scrubber
    // -------------------------------------------------------------------------

    /**
     * Strips ANSI CSI, OSC/DCS/SOS/PM/APC control strings, nF and 2-byte ESC sequences (7-bit
     * and 8-bit C1), and C0/DEL/C1/U+2028/U+2029 controls in strict O(N) time using monotonic
     * watermarks, replacing lone UTF-16 surrogates with U+FFFD while protecting {@code [REDACTED]}
     * markers against CSI fusion.
     */
    public static String scrubControlChars(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        int len = text.length();
        StringBuilder out = new StringBuilder(len);
        Watermark oscWm = new Watermark();
        Watermark stWm = new Watermark();
        int i = 0;
        while (i < len) {
            char c = text.charAt(i);
            if (c == 0x1B) {
                i = consume7BitEscString(text, i, oscWm, stWm);
                continue;
            }
            if (c == 0x9B) {
                i = consumeCsiTailString(text, i + 1, i + 1);
                continue;
            }
            int c1Kind = classifyC1CsKind(c);
            if (c1Kind != CS_NONE) {
                boolean allowBel = c1Kind == CS_OSC;
                int termEnd = scanControlStringTermString(text, i + 1, allowBel, allowBel ? oscWm : stWm);
                i = termEnd >= 0 ? termEnd : i + 1;
                continue;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(text.charAt(i + 1))) {
                    out.append(c).append(text.charAt(i + 1));
                    i += 2;
                    continue;
                }
                out.append('\uFFFD');
                i++;
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                out.append('\uFFFD');
                i++;
                continue;
            }
            if (c == '\r' && i + 1 < len && text.charAt(i + 1) == '\n') {
                out.append(' ');
                i += 2;
                continue;
            }
            if (c == '\r' || c == '\n' || c == '\t' || c == '\u2028' || c == '\u2029') {
                out.append(' ');
            } else if (!isDisallowedControl(c)) {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    private static int scanControlStringTermString(String text, int bodyStart, boolean allowBel, Watermark wm) {
        int n = text.length();
        if (wm != null && bodyStart <= wm.nextTerm) {
            if (wm.termEnd >= 0) {
                return wm.termEnd;
            }
            if (bodyStart < wm.nextTerm) {
                return -1;
            }
        }
        int j = bodyStart;
        while (j < n) {
            char ch = text.charAt(j);
            if ((allowBel && ch == 0x07) || ch == 0x9C) {
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = j + 1;
                }
                return j + 1;
            }
            if (ch == 0x1B) {
                if (j + 1 < n && text.charAt(j + 1) == '\\') {
                    if (wm != null) {
                        wm.nextTerm = j;
                        wm.termEnd = j + 2;
                    }
                    return j + 2;
                }
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = -1;
                }
                return -1;
            }
            if (ch == '\n' || ch == '\r' || ch == 0x90 || ch == 0x98 || ch == 0x9B
                    || ch == 0x9D || ch == 0x9E || ch == 0x9F) {
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = -1;
                }
                return -1;
            }
            j++;
        }
        if (wm != null) {
            wm.nextTerm = n;
            wm.termEnd = -1;
        }
        return -1;
    }

    private static int consumeCsiTailString(String text, int start, int fallback) {
        int n = text.length();
        int j = start;
        while (j < n && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x3F) {
            j++;
        }
        while (j < n && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2F) {
            j++;
        }
        if (j < n) {
            if (text.startsWith(REDACTED, j)) {
                return j;
            }
            char fin = text.charAt(j);
            if (fin >= 0x40 && fin <= 0x7E) {
                return j + 1;
            }
        }
        return fallback;
    }

    private static int consume7BitEscString(String text, int i, Watermark oscWm, Watermark stWm) {
        int n = text.length();
        if (i + 1 >= n) {
            return i + 1;
        }
        if (text.startsWith(REDACTED, i + 1)) {
            return i + 1;
        }
        char next = text.charAt(i + 1);
        if (next == '[') {
            if (text.startsWith(REDACTED, i + 1)) {
                return i + 1;
            }
            return consumeCsiTailString(text, i + 2, i + 2);
        }
        int csKind = classify7BitCsKind(next);
        if (csKind != CS_NONE) {
            boolean allowBel = csKind == CS_OSC;
            int termEnd = scanControlStringTermString(text, i + 2, allowBel, allowBel ? oscWm : stWm);
            return termEnd >= 0 ? termEnd : i + 1;
        }
        if (next >= 0x20 && next <= 0x2F) {
            int j = i + 1;
            int lim = Math.min(n, i + 1 + MAX_NF_INTERMEDIATES);
            while (j < lim && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2F) {
                j++;
            }
            if (j < n) {
                if (text.startsWith(REDACTED, j)) {
                    return j;
                }
                char fin = text.charAt(j);
                if (fin >= 0x30 && fin <= 0x7E) {
                    return j + 1;
                }
            }
            return i + 1;
        }
        if (is2ByteEcma48Esc(next)) {
            return i + 2;
        }
        return i + 1;
    }

    // -------------------------------------------------------------------------
    // Public redaction entrypoints
    // -------------------------------------------------------------------------

    /** Fail-closed O(N) redactor covering built-in Paymos credentials, auth headers, v1 hex, escapes, and ANSI/C1 splices. */
    public static String redactSecrets(String text, String... explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        List<String> list = null;
        if (explicitSecrets != null && explicitSecrets.length > 0) {
            list = new ArrayList<>(explicitSecrets.length);
            for (String s : explicitSecrets) {
                if (s != null && !s.isEmpty()) {
                    list.add(s);
                }
            }
        }
        return redactSecrets(text, list);
    }

    /** Fail-closed O(N) redactor collecting spans across raw, escape-decoded, and control-string views before applying once. */
    public static String redactSecrets(String text, Collection<String> explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        int[][] expandedExplicit = (explicitSecrets == null || explicitSecrets.isEmpty())
                ? null
                : expandExplicitSecrets(explicitSecrets);
        AhoCorasick ac = expandedExplicit == null ? null : AhoCorasick.build(expandedExplicit);

        BuildViewsResult viewsRes = buildMappedViews(text, true);
        if (viewsRes.exceeded()) {
            return REDACTED;
        }
        List<Span> spans = collectAllSpansAcrossViews(viewsRes.views(), ac, expandedExplicit);
        if (spans.isEmpty()) {
            return text;
        }
        String result = applySpans(text, spans);

        BuildViewsResult checkRes = buildMappedViews(result, true);
        if (checkRes.exceeded()) {
            return REDACTED;
        }
        if (!collectAllSpansAcrossViews(checkRes.views(), ac, expandedExplicit).isEmpty()) {
            return REDACTED;
        }
        return result;
    }

    /** Redacts secrets, strips ANSI/control characters and lone surrogates, and re-redacts against post-scrub splices. */
    public static String sanitizeForDisplay(String text, String... explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String first = redactSecrets(text, explicitSecrets);
        String scrubbed = scrubControlChars(first);
        return redactSecrets(scrubbed, explicitSecrets).trim();
    }

    /**
     * Redacts secrets, scrubs controls and lone surrogates, and truncates to at most
     * {@code maxChars} UTF-16 code units without splitting {@code [REDACTED]} or surrogate pairs.
     */
    public static String redactAndTruncate(String text, int maxChars, String... explicitSecrets) {
        if (maxChars <= 0 || text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = sanitizeForDisplay(text, explicitSecrets);
        if (sanitized.length() <= maxChars) {
            return sanitized;
        }
        String ellipsis = maxChars >= 3 ? "..." : "";
        int budget = maxChars - ellipsis.length();
        int cut = Math.min(budget, sanitized.length());
        cut = backUpOutOfRedactedToken(sanitized, cut);
        if (cut > 0 && Character.isHighSurrogate(sanitized.charAt(cut - 1))) {
            cut--;
        }
        int trimmedEnd = cut;
        if (!ellipsis.isEmpty()) {
            while (trimmedEnd > 0 && sanitized.charAt(trimmedEnd - 1) == ' ') {
                trimmedEnd--;
            }
        }
        String out = sanitized.substring(0, trimmedEnd) + ellipsis;
        if (containsControlChar(out) || !redactSecrets(out, explicitSecrets).equals(out)) {
            return maxChars >= REDACTED.length() ? REDACTED : "";
        }
        return out;
    }

    private static int backUpOutOfRedactedToken(String text, int cut) {
        if (cut <= 0 || cut >= text.length()) {
            return cut;
        }
        int searchStart = Math.max(0, cut - REDACTED.length() + 1);
        int idx = text.indexOf(REDACTED, searchStart);
        while (idx >= 0 && idx < cut) {
            if (idx + REDACTED.length() > cut) {
                return idx;
            }
            idx = text.indexOf(REDACTED, idx + REDACTED.length());
        }
        return cut;
    }

    // -------------------------------------------------------------------------
    // Multi-pass O(N) view builder (escape decoding + control-string views)
    // -------------------------------------------------------------------------

    private record BuildViewsResult(List<MappedView> views, boolean exceeded) {
    }

    private record PassResult(MappedView view, boolean changed) {
    }

    private static MappedView buildInitialView(String text) {
        int len = text.length();
        int[] cps = new int[len];
        int[] starts = new int[len];
        int[] ends = new int[len];
        int[] levels = new int[len];
        int out = 0;
        for (int i = 0; i < len; ) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(text.charAt(i + 1))) {
                    cps[out] = Character.toCodePoint(c, text.charAt(i + 1));
                    starts[out] = i;
                    ends[out] = i + 2;
                    levels[out] = 0;
                    out++;
                    i += 2;
                    continue;
                }
                cps[out] = REPLACEMENT_CHAR;
                starts[out] = i;
                ends[out] = i + 1;
                levels[out] = 0;
                out++;
                i++;
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                cps[out] = REPLACEMENT_CHAR;
                starts[out] = i;
                ends[out] = i + 1;
                levels[out] = 0;
                out++;
                i++;
                continue;
            }
            cps[out] = c;
            starts[out] = i;
            ends[out] = i + 1;
            levels[out] = 0;
            out++;
            i++;
        }
        if (out == len) {
            return new MappedView(cps, starts, ends, levels);
        }
        return new MappedView(
                Arrays.copyOf(cps, out),
                Arrays.copyOf(starts, out),
                Arrays.copyOf(ends, out),
                Arrays.copyOf(levels, out)
        );
    }

    private static BuildViewsResult buildMappedViews(String text, boolean includeControlViews) {
        MappedView initial = buildInitialView(text);
        List<MappedView> views = new ArrayList<>(MAX_DECODE_PASSES + 6);
        views.add(initial);
        int[] totalCps = {initial.cps().length};

        if (text.indexOf('\\') >= 0 || text.indexOf('%') >= 0) {
            if (appendDecodes(initial, 0, views, totalCps)) {
                return new BuildViewsResult(views, true);
            }
        }

        if (includeControlViews) {
            int baseCount = views.size();
            for (int idx = 0; idx < baseCount; idx++) {
                MappedView base = views.get(idx);
                int csMask = inspectCsMask(base);
                if (csMask != CS_NONE) {
                    PassResult fullStrip = stripTerminatedControlStrings(base, CS_NONE);
                    if (fullStrip.changed()) {
                        totalCps[0] += fullStrip.view().cps().length;
                        if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                            return new BuildViewsResult(views, true);
                        }
                        views.add(fullStrip.view());
                        if (appendDecodes(fullStrip.view(), idx, views, totalCps)) {
                            return new BuildViewsResult(views, true);
                        }
                    }
                    if (Integer.bitCount(csMask) >= 2) {
                        for (int targetKind : ALL_CS_KINDS) {
                            if ((csMask & targetKind) == 0) {
                                continue;
                            }
                            PassResult selStrip = stripTerminatedControlStrings(base, targetKind);
                            if (selStrip.changed()) {
                                totalCps[0] += selStrip.view().cps().length;
                                if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                                    return new BuildViewsResult(views, true);
                                }
                                views.add(selStrip.view());
                                if (appendDecodes(selStrip.view(), idx, views, totalCps)) {
                                    return new BuildViewsResult(views, true);
                                }
                            }
                        }
                    }
                }
                // Catch ANSI-split escape depth bombs and post-strip decoded ANSI (e.g. s\x1b[31m%1\x1b[31mb[31m...)
                if (hasAnsiOrControlAndEscapeLead(base.cps())) {
                    PassResult strippedAnsi = buildExplicitStrippedView(base);
                    if (strippedAnsi.changed() && hasDecodableEscape(strippedAnsi.view().cps())) {
                        totalCps[0] += strippedAnsi.view().cps().length;
                        if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                            return new BuildViewsResult(views, true);
                        }
                        views.add(strippedAnsi.view());
                        if (appendDecodes(strippedAnsi.view(), idx, views, totalCps)) {
                            return new BuildViewsResult(views, true);
                        }
                    }
                }
            }
        }
        return new BuildViewsResult(views, false);
    }

    private static boolean hasAnsiOrControlAndEscapeLead(int[] cps) {
        boolean hasCtrl = false;
        boolean hasEscLead = false;
        for (int cp : cps) {
            if (cp == 0x1B || cp == 0x9B || cp == 0x90 || cp == 0x98 || cp == 0x9D || cp == 0x9E || cp == 0x9F) {
                hasCtrl = true;
            } else if (cp == '%' || cp == '\\') {
                hasEscLead = true;
            }
            if (hasCtrl && hasEscLead) {
                return true;
            }
        }
        return false;
    }

    private static boolean appendDecodes(MappedView start, int startPass, List<MappedView> views, int[] totalCps) {
        MappedView cur = start;
        for (int pass = startPass + 1; pass <= MAX_DECODE_PASSES; pass++) {
            if (!hasDecodableEscape(cur.cps())) {
                return false;
            }
            PassResult next = decodeOneMappedPass(cur, pass);
            if (!next.changed() || Arrays.equals(next.view().cps(), cur.cps())) {
                return false;
            }
            totalCps[0] += next.view().cps().length;
            if (totalCps[0] > MAX_DERIVED_VIEW_CPS) {
                return true;
            }
            views.add(next.view());
            cur = next.view();
            if (pass == MAX_DECODE_PASSES && hasDecodableEscape(cur.cps())) {
                PassResult probe = decodeOneMappedPass(cur, pass + 1);
                if (probe.changed() && !Arrays.equals(probe.view().cps(), cur.cps())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasDecodableEscape(int[] cps) {
        int n = cps.length;
        for (int i = 0; i < n; i++) {
            int ch = cps[i];
            if (ch == '%' && isValidPercent(cps, i)) {
                return true;
            }
            if (ch == '\\') {
                int bsStart = i;
                while (i < n && cps[i] == '\\') {
                    i++;
                }
                int k = i - bsStart;
                if (i >= n) {
                    return false;
                }
                int nxt = cps[i];
                if (nxt == '"' || nxt == '\'') {
                    if ((k & 1) == 1) {
                        return true;
                    }
                } else if (isNonQuoteBackslashEscapeTarget(cps, i)) {
                    return true;
                }
                i--;
            }
        }
        return false;
    }

    private static PassResult decodeOneMappedPass(MappedView view, int passNum) {
        int[] s = view.cps();
        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int[] inLevels = view.bsLevel();
        int n = s.length;

        int cap = Math.max(16, n);
        int[] outCps = new int[cap];
        int[] outStarts = new int[cap];
        int[] outEnds = new int[cap];
        int[] outLevels = new int[cap];
        int outLen = 0;
        boolean changed = false;

        for (int i = 0; i < n; ) {
            int ch = s[i];

            // 1. Backslash runs processed strictly in O(k) — zero O(N^2) rescanning
            if (ch == '\\') {
                int bsEnd = i;
                while (bsEnd < n && s[bsEnd] == '\\') {
                    bsEnd++;
                }
                int k = bsEnd - i;
                if (bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'')) {
                    if ((k & 1) == 0) {
                        int need = outLen + k;
                        if (need > outCps.length) {
                            int newCap = Math.max(need, outCps.length * 2);
                            outCps = Arrays.copyOf(outCps, newCap);
                            outStarts = Arrays.copyOf(outStarts, newCap);
                            outEnds = Arrays.copyOf(outEnds, newCap);
                            outLevels = Arrays.copyOf(outLevels, newCap);
                        }
                        System.arraycopy(s, i, outCps, outLen, k);
                        System.arraycopy(inStarts, i, outStarts, outLen, k);
                        System.arraycopy(inEnds, i, outEnds, outLen, k);
                        System.arraycopy(inLevels, i, outLevels, outLen, k);
                        outLen += k;
                        i = bsEnd;
                        continue;
                    }
                    if ((k & 3) == 1) {
                        int litPairs = (k - 1) / 2;
                        int need = outLen + litPairs + 1;
                        if (need > outCps.length) {
                            int newCap = Math.max(need, outCps.length * 2);
                            outCps = Arrays.copyOf(outCps, newCap);
                            outStarts = Arrays.copyOf(outStarts, newCap);
                            outEnds = Arrays.copyOf(outEnds, newCap);
                            outLevels = Arrays.copyOf(outLevels, newCap);
                        }
                        for (int m = 0; m < litPairs; m++) {
                            outCps[outLen] = '\\';
                            outStarts[outLen] = inStarts[i + m * 2];
                            outEnds[outLen] = inEnds[i + m * 2 + 1];
                            outLevels[outLen] = 0;
                            outLen++;
                        }
                        outCps[outLen] = s[bsEnd];
                        outStarts[outLen] = inStarts[bsEnd - 1];
                        outEnds[outLen] = inEnds[bsEnd];
                        outLevels[outLen] = passNum;
                        outLen++;
                        changed = true;
                        i = bsEnd + 1;
                        continue;
                    }
                    int newCount = (k - 1) / 2;
                    int need = outLen + newCount;
                    if (need > outCps.length) {
                        int newCap = Math.max(need, outCps.length * 2);
                        outCps = Arrays.copyOf(outCps, newCap);
                        outStarts = Arrays.copyOf(outStarts, newCap);
                        outEnds = Arrays.copyOf(outEnds, newCap);
                        outLevels = Arrays.copyOf(outLevels, newCap);
                    }
                    for (int m = 0; m < newCount; m++) {
                        int st = inStarts[i + m * 2];
                        int en = (m == newCount - 1) ? inEnds[bsEnd - 1] : inEnds[i + m * 2 + 1];
                        outCps[outLen] = '\\';
                        outStarts[outLen] = st;
                        outEnds[outLen] = en;
                        outLevels[outLen] = 0;
                        outLen++;
                    }
                    changed = true;
                    i = bsEnd;
                    continue;
                }

                if (k >= 2) {
                    if (bsEnd < n && isNonQuoteBackslashEscapeTarget(s, bsEnd)) {
                        int pairs = k / 2;
                        int need = outLen + pairs;
                        if (need > outCps.length) {
                            int newCap = Math.max(need, outCps.length * 2);
                            outCps = Arrays.copyOf(outCps, newCap);
                            outStarts = Arrays.copyOf(outStarts, newCap);
                            outEnds = Arrays.copyOf(outEnds, newCap);
                            outLevels = Arrays.copyOf(outLevels, newCap);
                        }
                        for (int m = 0; m < pairs; m++) {
                            outCps[outLen] = '\\';
                            outStarts[outLen] = inStarts[i + m * 2];
                            outEnds[outLen] = inEnds[i + m * 2 + 1];
                            outLevels[outLen] = 0;
                            outLen++;
                        }
                        changed = true;
                        i += pairs * 2;
                        continue;
                    }
                    int need = outLen + k;
                    if (need > outCps.length) {
                        int newCap = Math.max(need, outCps.length * 2);
                        outCps = Arrays.copyOf(outCps, newCap);
                        outStarts = Arrays.copyOf(outStarts, newCap);
                        outEnds = Arrays.copyOf(outEnds, newCap);
                        outLevels = Arrays.copyOf(outLevels, newCap);
                    }
                    System.arraycopy(s, i, outCps, outLen, k);
                    System.arraycopy(inStarts, i, outStarts, outLen, k);
                    System.arraycopy(inEnds, i, outEnds, outLen, k);
                    System.arraycopy(inLevels, i, outLevels, outLen, k);
                    outLen += k;
                    i = bsEnd;
                    continue;
                }
            }

            // Ensure room for at least 1 output element
            if (outLen + 8 > outCps.length) {
                int newCap = Math.max(outLen + 8, outCps.length * 2);
                outCps = Arrays.copyOf(outCps, newCap);
                outStarts = Arrays.copyOf(outStarts, newCap);
                outEnds = Arrays.copyOf(outEnds, newCap);
                outLevels = Arrays.copyOf(outLevels, newCap);
            }

            // 2. Braced Unicode escape (backslash-u{000...H})
            if (ch == '\\' && i + 1 < n && (s[i + 1] == 'u' || s[i + 1] == 'U')) {
                int closeIdx = findBracedUnicodeEnd(s, i + 2);
                if (closeIdx > 0) {
                    int cp = parseBracedUnicodeValue(s, i + 2, closeIdx);
                    int emitted = (cp < 0 || cp > Character.MAX_CODE_POINT
                            || (cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE))
                            ? REPLACEMENT_CHAR
                            : cp;
                    outCps[outLen] = emitted;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[closeIdx];
                    outLevels[outLen] = 0;
                    outLen++;
                    changed = true;
                    i = closeIdx + 1;
                    continue;
                }
            }

            // 3a. 8-hex Unicode escape \UXXXXXXXX
            if (ch == '\\' && i + 1 < n && s[i + 1] == 'U' && isNHex(s, i + 2, 8)) {
                int cp8 = parseNHex(s, i + 2, 8);
                int emitted = (cp8 < 0 || cp8 > Character.MAX_CODE_POINT
                        || (cp8 >= Character.MIN_SURROGATE && cp8 <= Character.MAX_SURROGATE))
                        ? REPLACEMENT_CHAR
                        : cp8;
                outCps[outLen] = emitted;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i + 9];
                outLevels[outLen] = 0;
                outLen++;
                changed = true;
                i += 10;
                continue;
            }

            // 3b. 4-hex Unicode escape (backslash-uXXXX, combining UTF-16 surrogate pairs)
            if (ch == '\\' && i + 1 < n && (s[i + 1] == 'u' || s[i + 1] == 'U') && isNHex(s, i + 2, 4)) {
                int cu = parseNHex(s, i + 2, 4);
                if (cu >= 0xD800 && cu <= 0xDBFF
                        && i + 11 < n && s[i + 6] == '\\'
                        && (s[i + 7] == 'u' || s[i + 7] == 'U')
                        && isNHex(s, i + 8, 4)) {
                    int lo = parseNHex(s, i + 8, 4);
                    if (lo >= 0xDC00 && lo <= 0xDFFF) {
                        int combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00);
                        outCps[outLen] = combined;
                        outStarts[outLen] = inStarts[i];
                        outEnds[outLen] = inEnds[i + 11];
                        outLevels[outLen] = 0;
                        outLen++;
                        changed = true;
                        i += 12;
                        continue;
                    }
                }
                int emitted = (cu >= 0xD800 && cu <= 0xDFFF) ? REPLACEMENT_CHAR : cu;
                outCps[outLen] = emitted;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i + 5];
                outLevels[outLen] = 0;
                outLen++;
                changed = true;
                i += 6;
                continue;
            }

            // 4. 2-hex escape \xXX
            if (ch == '\\' && i + 1 < n && (s[i + 1] == 'x' || s[i + 1] == 'X') && isNHex(s, i + 2, 2)) {
                int cp = (hexVal(s[i + 2]) << 4) | hexVal(s[i + 3]);
                outCps[outLen] = cp;
                outStarts[outLen] = inStarts[i];
                outEnds[outLen] = inEnds[i + 3];
                outLevels[outLen] = 0;
                outLen++;
                changed = true;
                i += 4;
                continue;
            }

            // 5. JSON escaped slash \/ and single-char control escapes
            if (ch == '\\' && i + 1 < n) {
                int nxt = s[i + 1];
                int decoded = decodeSimpleJsonEscape(nxt);
                if (decoded >= 0) {
                    outCps[outLen] = decoded;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i + 1];
                    outLevels[outLen] = 0;
                    outLen++;
                    changed = true;
                    i += 2;
                    continue;
                }
            }

            // 6. Percent-encoding %XX
            if (ch == '%' && isValidPercent(s, i)) {
                int bVal = (hexVal(s[i + 1]) << 4) | hexVal(s[i + 2]);
                if (bVal < 0x80) {
                    outCps[outLen] = bVal;
                    outStarts[outLen] = inStarts[i];
                    outEnds[outLen] = inEnds[i + 2];
                    outLevels[outLen] = 0;
                    outLen++;
                    changed = true;
                    i += 3;
                    continue;
                }
                int runStart = i;
                ByteArrayOutputStream run = new ByteArrayOutputStream(8);
                while (i < n && isValidPercent(s, i)) {
                    int b = (hexVal(s[i + 1]) << 4) | hexVal(s[i + 2]);
                    if (b < 0x80) {
                        break;
                    }
                    run.write(b);
                    i += 3;
                }
                int spanS = inStarts[runStart];
                int spanE = inEnds[i - 1];
                byte[] rawBytes = run.toByteArray();
                if (rawBytes.length == 1 && isRawC1SequenceByte(rawBytes[0] & 0xFF)) {
                    outCps[outLen] = rawBytes[0] & 0xFF;
                    outStarts[outLen] = spanS;
                    outEnds[outLen] = spanE;
                    outLevels[outLen] = 0;
                    outLen++;
                } else {
                    String decoded = decodeUtf8Replace(rawBytes);
                    for (int k = 0; k < decoded.length(); ) {
                        int cp = decoded.codePointAt(k);
                        if (outLen >= outCps.length) {
                            int newCap = outCps.length * 2;
                            outCps = Arrays.copyOf(outCps, newCap);
                            outStarts = Arrays.copyOf(outStarts, newCap);
                            outEnds = Arrays.copyOf(outEnds, newCap);
                            outLevels = Arrays.copyOf(outLevels, newCap);
                        }
                        outCps[outLen] = cp;
                        outStarts[outLen] = spanS;
                        outEnds[outLen] = spanE;
                        outLevels[outLen] = 0;
                        outLen++;
                        k += Character.charCount(cp);
                    }
                }
                changed = true;
                continue;
            }

            outCps[outLen] = ch;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
            i++;
        }

        return new PassResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                changed
        );
    }

    private static int inspectCsMask(MappedView v) {
        int[] s = v.cps();
        int n = s.length;
        int mask = CS_NONE;
        for (int i = 0; i < n; i++) {
            int r = s[i];
            if (r == 0x1B && i + 1 < n && s[i + 1] < 0x80) {
                mask |= classify7BitCsKind(s[i + 1]);
            } else if (r >= 0x90 && r <= 0x9F) {
                mask |= classifyC1CsKind(r);
            }
        }
        return mask;
    }

    private static int scanControlStringTermCps(int[] s, int bodyStart, boolean allowBel, Watermark wm) {
        int n = s.length;
        if (wm != null && bodyStart <= wm.nextTerm) {
            if (wm.termEnd >= 0) {
                return wm.termEnd;
            }
            if (bodyStart < wm.nextTerm) {
                return -1;
            }
        }
        int j = bodyStart;
        while (j < n) {
            int c = s[j];
            if ((allowBel && c == 0x07) || c == 0x9C) {
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = j + 1;
                }
                return j + 1;
            }
            if (c == 0x1B) {
                if (j + 1 < n && s[j + 1] == '\\') {
                    if (wm != null) {
                        wm.nextTerm = j;
                        wm.termEnd = j + 2;
                    }
                    return j + 2;
                }
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = -1;
                }
                return -1;
            }
            if (c == '\n' || c == '\r' || c == 0x90 || c == 0x98 || c == 0x9B
                    || c == 0x9D || c == 0x9E || c == 0x9F) {
                if (wm != null) {
                    wm.nextTerm = j;
                    wm.termEnd = -1;
                }
                return -1;
            }
            j++;
        }
        if (wm != null) {
            wm.nextTerm = n;
            wm.termEnd = -1;
        }
        return -1;
    }

    private static PassResult stripTerminatedControlStrings(MappedView view, int unwrapKind) {
        int[] s = view.cps();
        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int[] inLevels = view.bsLevel();
        int n = s.length;

        int[] outCps = new int[n];
        int[] outStarts = new int[n];
        int[] outEnds = new int[n];
        int[] outLevels = new int[n];
        int outLen = 0;
        boolean changed = false;
        Watermark oscWm = new Watermark();
        Watermark stWm = new Watermark();

        for (int i = 0; i < n; ) {
            int r = s[i];
            if (r == 0x1B && i + 1 < n && s[i + 1] < 0x80) {
                int k = classify7BitCsKind(s[i + 1]);
                if (k != CS_NONE && k != unwrapKind) {
                    boolean allowBel = k == CS_OSC;
                    int end = scanControlStringTermCps(s, i + 2, allowBel, allowBel ? oscWm : stWm);
                    if (end >= 0) {
                        changed = true;
                        i = end;
                        continue;
                    }
                }
            } else if (r >= 0x90 && r <= 0x9F) {
                int k = classifyC1CsKind(r);
                if (k != CS_NONE && k != unwrapKind) {
                    boolean allowBel = k == CS_OSC;
                    int end = scanControlStringTermCps(s, i + 1, allowBel, allowBel ? oscWm : stWm);
                    if (end >= 0) {
                        changed = true;
                        i = end;
                        continue;
                    }
                }
            }
            outCps[outLen] = r;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
            i++;
        }
        return new PassResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                changed
        );
    }

    /**
     * Strictly O(N) introducer-stripped SGR-clean view (R2-C1):
     * <ul>
     *   <li>Strips parameterized SGR sequences ({@code \x1b[31m}, {@code \x1b[0m}) completely so
     *       styled prose and trailing resets preserve zero false positives.</li>
     *   <li>Strips ONLY the CSI introducer ({@code \x1b[} / {@code \x9b}) for non-SGR CSIs that
     *       carry parameter or intermediate bytes (and aborted CSIs), preserving parameter,
     *       intermediate, and final bytes verbatim with exact {@code origStarts}/{@code origEnds}
     *       so attackers cannot hide prefix/separator/secret chars inside CSI params/intermediates.</li>
     *   <li>Leaves zero-param non-SGR CSIs ({@code \x1b[K}, {@code \x1b[m}) intact so the
     *       Shift-Or Optional-CSI NFA can skip or emit them independently.</li>
     *   <li>Strips lone C0/C1 controls (excluding {@code \n}, {@code \r}, {@code \t}, {@code \x1b},
     *       {@code \x9b}) and {@code 0x7F}.</li>
     * </ul>
     */
    private static PassResult buildIntroducerStrippedSgrCleanView(MappedView view) {
        int[] s = view.cps();
        int n = s.length;
        boolean hasAnsi = false;
        for (int i = 0; i < n; i++) {
            if (s[i] == 0x1B || s[i] == 0x9B) {
                hasAnsi = true;
                break;
            }
        }
        if (!hasAnsi) {
            return new PassResult(view, false);
        }

        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int[] inLevels = view.bsLevel();
        int[] outCps = new int[n];
        int[] outStarts = new int[n];
        int[] outEnds = new int[n];
        int[] outLevels = new int[n];
        int outLen = 0;
        boolean changed = false;
        int pendingEscIdx = -1;

        for (int i = 0; i < n; ) {
            int r = s[i];
            if (r == 0x1B && i + 1 < n && s[i + 1] == '[') {
                int pStart = i + 2;
                int j = pStart;
                while (j < n && s[j] >= 0x30 && s[j] <= 0x3F) {
                    j++;
                }
                int intStart = j;
                while (j < n && s[j] >= 0x20 && s[j] <= 0x2F) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    int fin = s[j];
                    if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                        changed = true;
                        i = j + 1;
                        continue;
                    }
                    pendingEscIdx = -1;
                    if (j > pStart) {
                        // Non-SGR CSI with parameter or intermediate bytes: strip introducer only.
                        changed = true;
                        i = pStart;
                        continue;
                    }
                    // Zero-param non-SGR CSI (e.g. \x1b[K, \x1b[m): keep intact for Optional-CSI NFA.
                    for (int k = i; k <= j; k++) {
                        outCps[outLen] = s[k];
                        outStarts[outLen] = inStarts[k];
                        outEnds[outLen] = inEnds[k];
                        outLevels[outLen] = inLevels[k];
                        outLen++;
                    }
                    i = j + 1;
                    continue;
                }
                // Aborted CSI: strip introducer "\x1b[" only.
                pendingEscIdx = -1;
                changed = true;
                i = pStart;
                continue;
            }
            if (r == 0x1B) {
                // R3-C1: Strip ANY remaining 0x1B (nF ESC like \x1b- / \x1b<space>, 2-byte ESC, bare 0x1B)
                // so intermediate bytes are exposed and remember pendingEscIdx for bare-ESC CSI re-fusion.
                pendingEscIdx = i;
                changed = true;
                i++;
                continue;
            }
            if (r == 0x9B) {
                int pStart = i + 1;
                int j = pStart;
                while (j < n && s[j] >= 0x30 && s[j] <= 0x3F) {
                    j++;
                }
                int intStart = j;
                while (j < n && s[j] >= 0x20 && s[j] <= 0x2F) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    int fin = s[j];
                    if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                        changed = true;
                        i = j + 1;
                        continue;
                    }
                    pendingEscIdx = -1;
                    if (j > pStart) {
                        // Non-SGR C1 CSI with param/intermediate bytes: strip introducer 0x9B only.
                        changed = true;
                        i = pStart;
                        continue;
                    }
                    // Zero-param C1 CSI (e.g. \x9bK): keep intact for Optional-CSI NFA.
                    for (int k = i; k <= j; k++) {
                        outCps[outLen] = s[k];
                        outStarts[outLen] = inStarts[k];
                        outEnds[outLen] = inEnds[k];
                        outLevels[outLen] = inLevels[k];
                        outLen++;
                    }
                    i = j + 1;
                    continue;
                }
                // Aborted C1 CSI: strip 0x9B only.
                pendingEscIdx = -1;
                changed = true;
                i = pStart;
                continue;
            }
            if ((r <= 0x1F && r != '\n' && r != '\r' && r != '\t')
                    || r == 0x7F
                    || (r >= 0x80 && r <= 0x9F)) {
                changed = true;
                i++;
                continue;
            }
            if (r == '[' && pendingEscIdx >= 0 && !startsWithCps(s, i, REDACTED_CPS)) {
                // R3-C1: Bare-ESC CSI re-fusion (e.g. `HMAC-SHA\x1b\x1b[0m[256 ...`) after SGR stripping.
                int escIdx = pendingEscIdx;
                pendingEscIdx = -1;
                int pStart = i + 1;
                int j = pStart;
                while (j < n && s[j] >= 0x30 && s[j] <= 0x3F) {
                    j++;
                }
                int intStart = j;
                while (j < n && s[j] >= 0x20 && s[j] <= 0x2F) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    int fin = s[j];
                    if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                        changed = true;
                        i = j + 1;
                        continue;
                    }
                    if (j > pStart) {
                        changed = true;
                        i = pStart;
                        continue;
                    }
                    // Zero-param re-fused non-SGR CSI: re-emit as Optional-CSI for Shift-Or NFA.
                    outCps[outLen] = s[escIdx];
                    outStarts[outLen] = inStarts[escIdx];
                    outEnds[outLen] = inEnds[escIdx];
                    outLevels[outLen] = inLevels[escIdx];
                    outLen++;
                    for (int k = i; k <= j; k++) {
                        outCps[outLen] = s[k];
                        outStarts[outLen] = inStarts[k];
                        outEnds[outLen] = inEnds[k];
                        outLevels[outLen] = inLevels[k];
                        outLen++;
                    }
                    changed = true;
                    i = j + 1;
                    continue;
                }
                // Re-fused aborted CSI (e.g. `HMAC-SHA\x1b\x1b[0m[256 `): strip '[' only.
                changed = true;
                i = pStart;
                continue;
            }
            pendingEscIdx = -1;
            outCps[outLen] = r;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
            i++;
        }
        if (!changed) {
            return new PassResult(view, false);
        }
        return new PassResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                true
        );
    }

    private static PassResult buildExplicitStrippedView(MappedView view) {
        int[] s = view.cps();
        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int[] inLevels = view.bsLevel();
        int n = s.length;

        int[] outCps = new int[n];
        int[] outStarts = new int[n];
        int[] outEnds = new int[n];
        int[] outLevels = new int[n];
        int outLen = 0;
        boolean changed = false;
        Watermark oscWm = new Watermark();
        Watermark stWm = new Watermark();

        for (int i = 0; i < n; ) {
            int r = s[i];
            if (r == 0x1B) {
                changed = true;
                if (i + 1 >= n) {
                    i++;
                    continue;
                }
                int nxt = s[i + 1];
                if (nxt == '[') {
                    if (startsWithCps(s, i + 1, REDACTED_CPS)) {
                        i++;
                        continue;
                    }
                    int j = i + 2;
                    while (j < n && s[j] >= 0x30 && s[j] <= 0x3F) {
                        j++;
                    }
                    while (j < n && s[j] >= 0x20 && s[j] <= 0x2F) {
                        j++;
                    }
                    if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                        i = j + 1;
                    } else {
                        i += 2;
                    }
                    continue;
                }
                if (nxt < 0x80) {
                    int k = classify7BitCsKind(nxt);
                    if (k != CS_NONE) {
                        boolean allowBel = k == CS_OSC;
                        int end = scanControlStringTermCps(s, i + 2, allowBel, allowBel ? oscWm : stWm);
                        i = end >= 0 ? end : i + 2;
                        continue;
                    }
                }
                if (nxt >= 0x20 && nxt <= 0x2F) {
                    int j = i + 1;
                    int lim = Math.min(n, i + 1 + MAX_NF_INTERMEDIATES);
                    while (j < lim && s[j] >= 0x20 && s[j] <= 0x2F) {
                        j++;
                    }
                    if (j < n && s[j] >= 0x30 && s[j] <= 0x7E) {
                        i = j + 1;
                    } else {
                        i++;
                    }
                    continue;
                }
                if (nxt < 0x80 && is2ByteEcma48Esc(nxt)) {
                    i += 2;
                    continue;
                }
                i++;
                continue;
            }
            if (r == 0x9B) {
                changed = true;
                int j = i + 1;
                while (j < n && s[j] >= 0x30 && s[j] <= 0x3F) {
                    j++;
                }
                while (j < n && s[j] >= 0x20 && s[j] <= 0x2F) {
                    j++;
                }
                if (j < n && s[j] >= 0x40 && s[j] <= 0x7E) {
                    i = j + 1;
                } else {
                    i++;
                }
                continue;
            }
            int c1Kind = classifyC1CsKind(r);
            if (c1Kind != CS_NONE) {
                changed = true;
                boolean allowBel = c1Kind == CS_OSC;
                int end = scanControlStringTermCps(s, i + 1, allowBel, allowBel ? oscWm : stWm);
                i = end >= 0 ? end : i + 1;
                continue;
            }
            if (r == REPLACEMENT_CHAR || r == 0x7F || (r >= 0x80 && r <= 0x9F)
                    || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t')) {
                changed = true;
                i++;
                continue;
            }
            outCps[outLen] = r;
            outStarts[outLen] = inStarts[i];
            outEnds[outLen] = inEnds[i];
            outLevels[outLen] = inLevels[i];
            outLen++;
            i++;
        }
        return new PassResult(
                new MappedView(
                        Arrays.copyOf(outCps, outLen),
                        Arrays.copyOf(outStarts, outLen),
                        Arrays.copyOf(outEnds, outLen),
                        Arrays.copyOf(outLevels, outLen)
                ),
                changed
        );
    }

    // -------------------------------------------------------------------------
    // Single-pass O(N) / O(1)-RAM Optional-CSI Shift-Or Bitmask NFA
    // -------------------------------------------------------------------------

    private static void nextNfaToken(MappedView view, int i, NfToken out) {
        int[] s = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int n = s.length;
        int r = s[i];
        out.prevQuoteHint = 0;
        out.allHexCsiLen = 0;
        out.parameterlessSgr = false;

        if (r == 0x1B) {
            if (i + 1 >= n || startsWithCps(s, i + 1, REDACTED_CPS)) {
                out.kind = TOK_SKIP;
                out.nextI = i + 1;
                return;
            }
            int nxt = s[i + 1];
            if (nxt == '[') {
                int pStart = i + 2;
                int j = pStart;
                while (j < n && s[j] >= 0x30 && s[j] <= 0x3F) {
                    j++;
                }
                int intStart = j;
                int interQuote = 0;
                while (j < n && s[j] >= 0x20 && s[j] <= 0x2F) {
                    if (s[j] == '"' || s[j] == '\'') {
                        interQuote = s[j];
                    }
                    j++;
                }
                if (j < n) {
                    if (startsWithCps(s, j, REDACTED_CPS)) {
                        out.kind = TOK_SKIP;
                        out.nextI = j;
                        return;
                    }
                    if (s[j] >= 0x40 && s[j] <= 0x7E) {
                        int fin = s[j];
                        if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                            out.kind = TOK_SKIP;
                            out.nextI = j + 1;
                            return;
                        }
                        boolean paramlessSgr = (fin == 'm' && pStart == j);
                        out.kind = TOK_OPTIONAL;
                        out.emitCp = fin;
                        out.spanStart = os[i];
                        out.spanEnd = oe[j];
                        out.nextI = j + 1;
                        out.prevQuoteHint = interQuote;
                        out.allHexCsiLen = computeAllHexNonSgrCsiLen(s, pStart, intStart, j, fin);
                        out.parameterlessSgr = paramlessSgr;
                        return;
                    }
                }
                // Aborted CSI (e.g. \x1b[12345678): strip introducer "\x1b[" so trailing digits remain visible.
                out.kind = TOK_SKIP;
                out.nextI = pStart;
                return;
            }
            if (nxt >= 0x20 && nxt <= 0x2F) {
                int j = i + 1;
                int lim = Math.min(n, i + 1 + MAX_NF_INTERMEDIATES);
                int interQuote = 0;
                while (j < lim && s[j] >= 0x20 && s[j] <= 0x2F) {
                    if (s[j] == '"' || s[j] == '\'') {
                        interQuote = s[j];
                    }
                    j++;
                }
                if (j < n) {
                    if (startsWithCps(s, j, REDACTED_CPS)) {
                        out.kind = TOK_SKIP;
                        out.nextI = j;
                        return;
                    }
                    if (s[j] >= 0x30 && s[j] <= 0x7E) {
                        out.kind = TOK_OPTIONAL;
                        out.emitCp = s[j];
                        out.spanStart = os[i];
                        out.spanEnd = oe[j];
                        out.nextI = j + 1;
                        out.prevQuoteHint = interQuote;
                        return;
                    }
                }
                out.kind = TOK_SKIP;
                out.nextI = i + 1;
                return;
            }
            if (nxt == ']') {
                int nextPos = i + 2;
                int d = nextPos;
                while (d < n && isAsciiDigit(s[d])) {
                    d++;
                }
                if (d > nextPos && d < n && s[d] == ';') {
                    nextPos = d + 1;
                }
                out.kind = TOK_SKIP;
                out.nextI = nextPos;
                return;
            }
            if (nxt == '^') {
                out.kind = TOK_SKIP;
                out.nextI = i + 2;
                return;
            }
            if (nxt == '_' || nxt == 'P' || nxt == 'X') {
                out.kind = TOK_OPTIONAL;
                out.emitCp = nxt;
                out.spanStart = os[i];
                out.spanEnd = oe[i + 1];
                out.nextI = i + 2;
                return;
            }
            if (nxt < 0x80 && is2ByteEcma48Esc(nxt)) {
                out.kind = TOK_OPTIONAL;
                out.emitCp = nxt;
                out.spanStart = os[i];
                out.spanEnd = oe[i + 1];
                out.nextI = i + 2;
                return;
            }
            out.kind = TOK_SKIP;
            out.nextI = i + 1;
            return;
        }

        if (r == 0x9B) {
            int pStart = i + 1;
            int j = pStart;
            while (j < n && s[j] >= 0x30 && s[j] <= 0x3F) {
                j++;
            }
            int intStart = j;
            int interQuote = 0;
            while (j < n && s[j] >= 0x20 && s[j] <= 0x2F) {
                if (s[j] == '"' || s[j] == '\'') {
                    interQuote = s[j];
                }
                j++;
            }
            if (j < n) {
                if (startsWithCps(s, j, REDACTED_CPS)) {
                    out.kind = TOK_SKIP;
                    out.nextI = j;
                    return;
                }
                if (s[j] >= 0x40 && s[j] <= 0x7E) {
                    int fin = s[j];
                    if (isParameterizedSgrCsi(s, pStart, intStart, j, fin)) {
                        out.kind = TOK_SKIP;
                        out.nextI = j + 1;
                        return;
                    }
                    boolean paramlessSgr = (fin == 'm' && pStart == j);
                    out.kind = TOK_OPTIONAL;
                    out.emitCp = fin;
                    out.spanStart = os[i];
                    out.spanEnd = oe[j];
                    out.nextI = j + 1;
                    out.prevQuoteHint = interQuote;
                    out.allHexCsiLen = computeAllHexNonSgrCsiLen(s, pStart, intStart, j, fin);
                    out.parameterlessSgr = paramlessSgr;
                    return;
                }
            }
            out.kind = TOK_SKIP;
            out.nextI = pStart;
            return;
        }

        if (r == 0x9D) {
            int nextPos = i + 1;
            int d = nextPos;
            while (d < n && isAsciiDigit(s[d])) {
                d++;
            }
            if (d > nextPos && d < n && s[d] == ';') {
                nextPos = d + 1;
            }
            out.kind = TOK_SKIP;
            out.nextI = nextPos;
            return;
        }

        if (r == REPLACEMENT_CHAR || r == 0x7F || (r >= 0x80 && r <= 0x9F)
                || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t')) {
            out.kind = TOK_SKIP;
            out.nextI = i + 1;
            return;
        }

        out.kind = TOK_NORMAL;
        out.emitCp = r;
        out.spanStart = os[i];
        out.spanEnd = oe[i];
        out.nextI = i + 1;
    }

    private static boolean isParameterizedSgrCsi(int[] s, int pStart, int intStart, int finIdx, int fin) {
        if (fin != 'm' || intStart != finIdx || pStart == finIdx) {
            return false;
        }
        for (int k = pStart; k < intStart; k++) {
            if (!isAsciiDigit(s[k]) && s[k] != ';') {
                return false;
            }
        }
        return true;
    }

    private static int computeAllHexNonSgrCsiLen(int[] s, int pStart, int intStart, int finIdx, int fin) {
        if (intStart != finIdx || !isHexCp(fin)) {
            return 0;
        }
        for (int k = pStart; k < intStart; k++) {
            if (!isHexCp(s[k])) {
                return 0;
            }
        }
        return (finIdx - pStart) + 1;
    }

    private static final class QuoteTracker {
        private final int[] cps;
        private final int[] origStarts;
        private final int[] origEnds;
        private final int[] bsLevel;
        private int pos;
        private final List<QuoteFrame> stack = new ArrayList<>(4);

        QuoteTracker(MappedView v) {
            this.cps = v.cps();
            this.origStarts = v.origStarts();
            this.origEnds = v.origEnds();
            this.bsLevel = v.bsLevel();
        }

        boolean isOpen(int q, int kind, int level) {
            for (int i = 0; i < stack.size(); i++) {
                QuoteFrame fr = stack.get(i);
                if (fr.quote() == q && fr.kind() == kind && fr.level() == level) {
                    return true;
                }
            }
            return false;
        }

        private void toggle(int q, int kind, int level) {
            for (int i = stack.size() - 1; i >= 0; i--) {
                QuoteFrame fr = stack.get(i);
                if (fr.quote() == q && fr.kind() == kind && fr.level() == level) {
                    while (stack.size() > i) {
                        stack.remove(stack.size() - 1);
                    }
                    return;
                }
            }
            stack.add(new QuoteFrame(q, kind, level));
        }

        void advanceTo(int target) {
            int n = cps.length;
            int lim = Math.min(target, n);
            while (pos < lim) {
                int c = cps[pos];
                if (c == '\n' || c == '\r') {
                    if (origEnds[pos] - origStarts[pos] == 1) {
                        stack.clear();
                    }
                    pos++;
                    continue;
                }
                if (c == '\\') {
                    int bsStart = pos;
                    while (pos < n && cps[pos] == '\\') {
                        pos++;
                    }
                    int k = pos - bsStart;
                    if ((k & 1) == 1 && pos < n) {
                        int esc = cps[pos];
                        if (esc == '"' || esc == '\'') {
                            int escLvl = Integer.numberOfTrailingZeros(k + 1);
                            if (esc == '\'' && isEnglishContractionAt(cps, pos)) {
                                pos++;
                                continue;
                            }
                            if (esc == '\'' && !isOpen('\'', QUOTE_ESCAPED, escLvl)
                                    && isEnglishPluralPossessiveAt(cps, pos)) {
                                pos++;
                                continue;
                            }
                            toggle(esc, QUOTE_ESCAPED, escLvl);
                        }
                        pos++;
                    }
                    continue;
                }
                if (c == '"' || c == '\'') {
                    int dl = bsLevel[pos];
                    if (dl == 0 && origEnds[pos] - origStarts[pos] > 1) {
                        pos++;
                        continue;
                    }
                    int kind = dl > 0 ? QUOTE_DECODED : QUOTE_RAW;
                    if (c == '\'' && isEnglishContractionAt(cps, pos)) {
                        pos++;
                        continue;
                    }
                    if (c == '\'' && !isOpen('\'', kind, dl) && isEnglishPluralPossessiveAt(cps, pos)) {
                        pos++;
                        continue;
                    }
                    toggle(c, kind, dl);
                }
                pos++;
            }
        }
    }

    private static final class ShiftOrScanner {
        private final MappedView rawView;
        private final MappedView view;
        private final QuoteTracker rawQt;
        private final QuoteTracker viewQt;
        private int rawIdx;

        private int credRunStart = -1;
        private int credRunEnd = -1;
        private int credBodyEnd = -1;
        private boolean credAllStars;

        private int v1WsRunStart = -1;
        private int v1WsRunEnd = -1;
        private int v1EqRunStart = -1;
        private int v1EqRunEnd = -1;
        private int v1QuoteProbeStart = -1;
        private int v1QuoteProbeEnd = -1;
        private int v1QuoteProbeChar;
        private int v1QuoteProbeAfter = -1;
        private int v1HexRunStart = -1;
        private int v1HexRunEnd = -1;

        private int authSepRunStart = -1;
        private int authSepRunEnd = -1;
        private int authSepLastSepIdx = -1;
        private int authSepLastColonOrEqIdx = -1;
        private int authSepFirstOptAfterLastSep = -1;

        private int authDecoyRunStart = -1;
        private int authDecoyRunEnd = -1;
        private int lastDecoyOptPos = -1;

        private int authUnqRunStart = -1;
        private int authUnqRunEnd = -1;
        private boolean authUnqCovered;

        private int authQuotedRunStart = -1;
        private int authQuotedRunEnd = -1;
        private boolean authQuotedCovered;

        private final int[] authParamUnclosedWm = new int[]{-1, -1};

        private final int[] visBuf = new int[32];

        private final NfToken subTok = new NfToken();

        ShiftOrScanner(MappedView rawView, MappedView view) {
            this.rawView = rawView;
            this.view = view;
            this.rawQt = new QuoteTracker(rawView);
            this.viewQt = new QuoteTracker(view);
        }

        private void advanceQuotesTo(int viewIdx) {
            int origOffset = view.origStarts()[viewIdx];
            int[] rawStarts = rawView.origStarts();
            int rawLen = rawStarts.length;
            while (rawIdx < rawLen && rawStarts[rawIdx] < origOffset) {
                rawIdx++;
            }
            rawQt.advanceTo(rawIdx);
            viewQt.advanceTo(viewIdx);
        }

        void scanCredBody(int startOffset, int bodyStart, List<Span> outSpans) {
            int[] s = view.cps();
            int[] oe = view.origEnds();
            int n = s.length;
            if (bodyStart >= n) {
                return;
            }
            if (credRunStart <= bodyStart && bodyStart < credRunEnd) {
                if (!credAllStars && credBodyEnd > startOffset) {
                    outSpans.add(new Span(startOffset, credBodyEnd));
                }
                return;
            }

            int p = bodyStart;
            int lastBodyEnd = -1;
            int lastTrimDotEnd = -1;
            boolean allStars = true;
            boolean hasVisible = false;
            boolean trailingDot = false;

            while (p < n) {
                nextNfaToken(view, p, subTok);
                if (subTok.kind == TOK_SKIP) {
                    p = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    if (!subTok.parameterlessSgr && isCredentialBodyCp(subTok.emitCp)) {
                        hasVisible = true;
                        if (subTok.emitCp != '*') {
                            allStars = false;
                        }
                        if (subTok.emitCp != '.') {
                            lastTrimDotEnd = subTok.spanEnd;
                            trailingDot = false;
                        } else {
                            trailingDot = true;
                        }
                        lastBodyEnd = subTok.spanEnd;
                    }
                    p = subTok.nextI;
                    continue;
                }
                int ch = subTok.emitCp;
                if (ch == '%') {
                    if (isValidPercent(s, p)) {
                        int decByte = (hexVal(s[p + 1]) << 4) | hexVal(s[p + 2]);
                        if (decByte <= 0x20 || decByte == 0x7F
                                || (decByte < 0x80 && isCredentialDelimiter(decByte))) {
                            break;
                        }
                        hasVisible = true;
                        allStars = false;
                        lastBodyEnd = oe[p + 2];
                        lastTrimDotEnd = lastBodyEnd;
                        trailingDot = false;
                        p += 3;
                        continue;
                    }
                    hasVisible = true;
                    allStars = false;
                    lastBodyEnd = subTok.spanEnd;
                    lastTrimDotEnd = lastBodyEnd;
                    trailingDot = false;
                    p = subTok.nextI;
                    continue;
                }
                if (ch == '\\' && p + 1 < n && s[p + 1] == '/') {
                    hasVisible = true;
                    allStars = false;
                    lastBodyEnd = oe[p + 1];
                    lastTrimDotEnd = lastBodyEnd;
                    trailingDot = false;
                    p += 2;
                    continue;
                }
                if (isCredentialBodyCp(ch)) {
                    hasVisible = true;
                    if (ch != '*') {
                        allStars = false;
                    }
                    if (ch != '.') {
                        lastTrimDotEnd = subTok.spanEnd;
                        trailingDot = false;
                    } else {
                        trailingDot = true;
                    }
                    lastBodyEnd = subTok.spanEnd;
                    p = subTok.nextI;
                    continue;
                }
                break;
            }

            int endOffset = (trailingDot && lastTrimDotEnd > startOffset) ? lastTrimDotEnd : lastBodyEnd;
            credRunStart = bodyStart;
            credRunEnd = p;
            credBodyEnd = endOffset;
            credAllStars = !hasVisible || allStars;

            if (hasVisible && !allStars && endOffset > startOffset) {
                outSpans.add(new Span(startOffset, endOffset));
            }
        }

        void scanV1Value(int afterV1, int leadQuote, List<Span> outSpans) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int n = s.length;
            int p = afterV1;
            if (p >= n) {
                return;
            }

            boolean matchedQuote = false;
            if (leadQuote != 0) {
                int qScan = p;
                while (qScan < n) {
                    nextNfaToken(view, qScan, subTok);
                    if (subTok.kind == TOK_SKIP) {
                        qScan = subTok.nextI;
                        continue;
                    }
                    if (subTok.kind == TOK_NORMAL && subTok.emitCp == leadQuote) {
                        matchedQuote = true;
                        p = subTok.nextI;
                    }
                    break;
                }
            }

            p = skipV1WsAndControls(p);
            if (p >= n) {
                return;
            }

            nextNfaToken(view, p, subTok);
            boolean sepTokenEligible = subTok.kind == TOK_NORMAL
                    || (subTok.kind == TOK_OPTIONAL && !subTok.parameterlessSgr);
            if (!sepTokenEligible) {
                return;
            }
            if (subTok.emitCp == '=') {
                p = subTok.nextI;
            } else if (subTok.emitCp == ':' && matchedQuote) {
                p = subTok.nextI;
            } else if (subTok.emitCp == ':') {
                int afterColon = subTok.nextI;
                while (afterColon < n) {
                    nextNfaToken(view, afterColon, subTok);
                    if (subTok.kind == TOK_SKIP) {
                        afterColon = subTok.nextI;
                        continue;
                    }
                    break;
                }
                if (afterColon < n
                        && (subTok.kind == TOK_NORMAL || (subTok.kind == TOK_OPTIONAL && !subTok.parameterlessSgr))
                        && subTok.emitCp == '=') {
                    p = subTok.nextI;
                } else {
                    return;
                }
            } else {
                return;
            }

            // Skip repeated =, :, whitespace, and controls (catches v1==, v1:=, v1= =, v1=\x1b=) in O(N)
            if (v1EqRunStart <= p && p < v1EqRunEnd) {
                p = v1EqRunEnd;
            } else {
                int eqStart = p;
                while (p < n) {
                    p = skipV1WsAndControls(p);
                    if (p >= n) {
                        break;
                    }
                    nextNfaToken(view, p, subTok);
                    if ((subTok.kind == TOK_NORMAL || (subTok.kind == TOK_OPTIONAL && !subTok.parameterlessSgr))
                            && (subTok.emitCp == '=' || subTok.emitCp == ':')) {
                        p = subTok.nextI;
                    } else {
                        break;
                    }
                }
                if (p - eqStart >= 4 && p > v1EqRunEnd) {
                    v1EqRunStart = eqStart;
                    v1EqRunEnd = p;
                }
            }
            if (p >= n) {
                return;
            }

            // Optional opening quote preceded by non-hex controls (R2-C2: never skip past hex-bearing TOK_OPTIONALs)
            int valOpenQuote = 0;
            if (v1QuoteProbeStart <= p && p < v1QuoteProbeEnd) {
                if (v1QuoteProbeChar != 0) {
                    valOpenQuote = v1QuoteProbeChar;
                    p = skipV1WsAndControls(v1QuoteProbeAfter);
                }
            } else {
                int qStart = p;
                int qProbe = p;
                int foundQuote = 0;
                int afterQuote = -1;
                while (qProbe < n) {
                    nextNfaToken(view, qProbe, subTok);
                    if (subTok.kind == TOK_SKIP) {
                        qProbe = subTok.nextI;
                        continue;
                    }
                    if (subTok.kind == TOK_OPTIONAL) {
                        if (subTok.allHexCsiLen > 0 || (!subTok.parameterlessSgr && isHexCp(subTok.emitCp))) {
                            break;
                        }
                        qProbe = subTok.nextI;
                        continue;
                    }
                    if (isV1Whitespace(subTok.emitCp)) {
                        qProbe = subTok.nextI;
                        continue;
                    }
                    if (subTok.emitCp == '"' || subTok.emitCp == '\'') {
                        foundQuote = subTok.emitCp;
                        afterQuote = subTok.nextI;
                    }
                    break;
                }
                if (qProbe > v1QuoteProbeEnd) {
                    v1QuoteProbeStart = qStart;
                    v1QuoteProbeEnd = qProbe;
                    v1QuoteProbeChar = foundQuote;
                    v1QuoteProbeAfter = afterQuote;
                }
                if (foundQuote != 0) {
                    valOpenQuote = foundQuote;
                    p = skipV1WsAndControls(afterQuote);
                }
            }
            if (p >= n) {
                return;
            }

            // O(N) monotonic hex-run watermark: prevents quadratic rescanning on `\x1b[v\x1b1\x1b=` floods.
            if (v1HexRunStart <= p && p < v1HexRunEnd) {
                return;
            }
            int hexLoopStart = p;

            int hexStartOffset = -1;
            int lastHexEndOffset = -1;
            int hexCount = 0;
            boolean sawNormalHex = false;
            while (p < n) {
                nextNfaToken(view, p, subTok);
                if (subTok.kind == TOK_SKIP) {
                    p = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    if (subTok.allHexCsiLen > 0) {
                        if (hexStartOffset < 0) {
                            hexStartOffset = subTok.spanStart;
                        }
                        hexCount += subTok.allHexCsiLen;
                        lastHexEndOffset = subTok.spanEnd;
                    } else if (!subTok.parameterlessSgr && isHexCp(subTok.emitCp)) {
                        if (hexStartOffset < 0) {
                            hexStartOffset = subTok.spanStart;
                        }
                        hexCount++;
                        lastHexEndOffset = subTok.spanEnd;
                    }
                    p = subTok.nextI;
                    continue;
                }
                if (isHexCp(subTok.emitCp)) {
                    sawNormalHex = true;
                    if (hexStartOffset < 0) {
                        hexStartOffset = os[p];
                    }
                    hexCount++;
                    lastHexEndOffset = subTok.spanEnd;
                    p = subTok.nextI;
                    continue;
                }
                break;
            }

            if (p > v1HexRunEnd) {
                v1HexRunStart = hexLoopStart;
                v1HexRunEnd = p;
            }

            // Fallback for C-3 / R3-C2 (`v1= \x1b[a"0123456789abcdef"`, `v1= \x1b[a "0123456789abcdef"`):
            // if ONLY short TOK_OPTIONAL hex controls (< 16) preceded an opening quote (with optional
            // whitespace/controls in between), enter quoted mode and scan inside the quote.
            if (hexCount < 16 && valOpenQuote == 0 && !sawNormalHex && p < n) {
                int qPos = skipV1WsAndControls(p);
                if (qPos < n && (s[qPos] == '"' || s[qPos] == '\'')) {
                    valOpenQuote = s[qPos];
                    p = skipV1WsAndControls(qPos + 1);
                    if (p >= n || (v1HexRunStart <= p && p < v1HexRunEnd)) {
                        return;
                    }
                    int quotedHexStart = p;
                    hexStartOffset = -1;
                    lastHexEndOffset = -1;
                    hexCount = 0;
                    while (p < n) {
                        nextNfaToken(view, p, subTok);
                        if (subTok.kind == TOK_SKIP) {
                            p = subTok.nextI;
                            continue;
                        }
                        if (subTok.kind == TOK_OPTIONAL) {
                            if (subTok.allHexCsiLen > 0) {
                                if (hexStartOffset < 0) {
                                    hexStartOffset = subTok.spanStart;
                                }
                                hexCount += subTok.allHexCsiLen;
                                lastHexEndOffset = subTok.spanEnd;
                            } else if (!subTok.parameterlessSgr && isHexCp(subTok.emitCp)) {
                                if (hexStartOffset < 0) {
                                    hexStartOffset = subTok.spanStart;
                                }
                                hexCount++;
                                lastHexEndOffset = subTok.spanEnd;
                            }
                            p = subTok.nextI;
                            continue;
                        }
                        if (isHexCp(subTok.emitCp)) {
                            if (hexStartOffset < 0) {
                                hexStartOffset = os[p];
                            }
                            hexCount++;
                            lastHexEndOffset = subTok.spanEnd;
                            p = subTok.nextI;
                            continue;
                        }
                        break;
                    }
                    if (p > v1HexRunEnd) {
                        v1HexRunStart = quotedHexStart;
                        v1HexRunEnd = p;
                    }
                }
            }

            if (hexStartOffset < 0 || lastHexEndOffset <= hexStartOffset) {
                return;
            }
            int rightP = p;
            if (valOpenQuote != 0) {
                rightP = skipV1WsAndControls(rightP);
            }
            boolean rightOk = rightP >= n
                    || (valOpenQuote != 0 && s[rightP] == valOpenQuote)
                    || !isAsciiAlnum(s[rightP]);
            if (hexCount >= 64 || (hexCount >= 16 && rightOk)) {
                outSpans.add(new Span(hexStartOffset, lastHexEndOffset));
            }
        }

        private int skipV1WsAndControls(int p) {
            int[] s = view.cps();
            int n = s.length;
            if (v1WsRunStart <= p && p < v1WsRunEnd) {
                return v1WsRunEnd;
            }
            int start = p;
            while (p < n) {
                nextNfaToken(view, p, subTok);
                if (subTok.kind == TOK_SKIP) {
                    p = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    if (!subTok.parameterlessSgr
                            && (subTok.emitCp == '=' || subTok.emitCp == ':' || isHexCp(subTok.emitCp))) {
                        break;
                    }
                    p = subTok.nextI;
                    continue;
                }
                if (isV1Whitespace(subTok.emitCp)) {
                    p = subTok.nextI;
                    continue;
                }
                break;
            }
            if (p - start >= 4 && p > v1WsRunEnd) {
                v1WsRunStart = start;
                v1WsRunEnd = p;
            }
            return p;
        }

        void scanAuthValue(
                String scheme,
                int schemeWordStartIdx,
                int schemeStartIdx,
                int afterScheme,
                List<Span> outSpans
        ) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int[] lvl = view.bsLevel();
            int n = s.length;

            int p = afterScheme;
            boolean sepHadColonOrEq;
            int firstSkippedOptPos;
            if (authSepRunStart <= p && p < authSepRunEnd) {
                if (p > authSepLastSepIdx) {
                    return;
                }
                sepHadColonOrEq = (p <= authSepLastColonOrEqIdx);
                firstSkippedOptPos = authSepFirstOptAfterLastSep;
                p = authSepRunEnd;
            } else {
                int sepStart = p;
                int lastSepIdx = -1;
                int lastColonOrEqIdx = -1;
                int firstOptAfterSep = -1;
                while (p < n) {
                    nextNfaToken(view, p, subTok);
                    if (subTok.kind == TOK_SKIP) {
                        p = subTok.nextI;
                        continue;
                    }
                    if (subTok.kind == TOK_OPTIONAL) {
                        if (!subTok.parameterlessSgr && (subTok.emitCp == ':' || subTok.emitCp == '=')) {
                            if (firstOptAfterSep >= 0) {
                                // R2-C2: Preserve ANSI-split token starting at firstOptAfterSep instead of discarding it.
                                break;
                            }
                            lastSepIdx = p;
                            lastColonOrEqIdx = p;
                            p = subTok.nextI;
                            continue;
                        }
                        if (lastSepIdx >= 0 && firstOptAfterSep < 0
                                && !subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                            firstOptAfterSep = p;
                        }
                        p = subTok.nextI;
                        continue;
                    }
                    if (subTok.kind == TOK_NORMAL
                            && (isAuthSeparator(subTok.emitCp) || subTok.emitCp == ':' || subTok.emitCp == '=')) {
                        if (firstOptAfterSep >= 0) {
                            // R2-C2: Break on separator after ANSI-split token (e.g. `Bearer: \x1b[A...\x1b[H ok`).
                            break;
                        }
                        lastSepIdx = p;
                        if (subTok.emitCp == ':' || subTok.emitCp == '=') {
                            lastColonOrEqIdx = p;
                        }
                        p = subTok.nextI;
                        continue;
                    }
                    break;
                }
                if (firstOptAfterSep < 0 && p - sepStart >= 4 && p > authSepRunEnd) {
                    authSepRunStart = sepStart;
                    authSepRunEnd = p;
                    authSepLastSepIdx = lastSepIdx;
                    authSepLastColonOrEqIdx = lastColonOrEqIdx;
                    authSepFirstOptAfterLastSep = -1;
                }
                if (lastSepIdx < 0) {
                    return;
                }
                sepHadColonOrEq = (lastColonOrEqIdx >= 0);
                firstSkippedOptPos = firstOptAfterSep;
            }

            if (p >= n) {
                if (firstSkippedOptPos >= 0) {
                    p = firstSkippedOptPos;
                    firstSkippedOptPos = -1;
                } else {
                    return;
                }
            } else {
                // R3-C2: If TOK_OPTIONAL token chars preceded a quote/decoy (e.g. `Bearer: \x1b[A...\x1b[F"ok"`
                // or `Bearer: \x1b[A...\x1b[F"" foo`), try scanning the unquoted TOK_OPTIONAL run FIRST, and
                // only enter decoy/quote mode if that run produced no span (preserving `Bearer \x1b[K"REALTOKEN99"`).
                if (firstSkippedOptPos >= 0 && (s[p] == '"' || s[p] == '\'' || s[p] == '(')) {
                    int spansBefore = outSpans.size();
                    scanAuthBody(scheme, schemeWordStartIdx, schemeStartIdx, firstSkippedOptPos,
                            false, 0, 0, sepHadColonOrEq, outSpans);
                    if (outSpans.size() > spansBefore) {
                        return;
                    }
                    firstSkippedOptPos = -1;
                }
                // Skip decoy empty/whitespace quotes (`""`, `"   "`) or wrapped repeated schemes (`"Bearer"`, `(Bearer)`)
                while (p < n) {
                    int afterDecoy = skipDecoyAuthWrappers(p);
                    if (afterDecoy == p) {
                        break;
                    }
                    p = afterDecoy;
                    firstSkippedOptPos = -1;
                    if (p >= n) {
                        return;
                    }
                    if (lastDecoyOptPos >= 0 && (s[p] == '"' || s[p] == '\'' || s[p] == '(')) {
                        int optPos = lastDecoyOptPos;
                        lastDecoyOptPos = -1;
                        int spansBefore = outSpans.size();
                        scanAuthBody(scheme, schemeWordStartIdx, schemeStartIdx, optPos,
                                false, 0, 0, sepHadColonOrEq, outSpans);
                        if (outSpans.size() > spansBefore) {
                            return;
                        }
                        continue;
                    }
                    break;
                }
            }

            boolean quoted = false;
            int openQuote = 0;
            int openQuoteLevel = 0;
            if (s[p] == '"' || s[p] == '\'') {
                int dl = lvl[p];
                if (dl > 0 || oe[p] - os[p] == 1) {
                    advanceQuotesTo(p);
                    if (dl == 0) {
                        if (rawQt.isOpen(s[p], QUOTE_RAW, 0) || viewQt.isOpen(s[p], QUOTE_RAW, 0)) {
                            return;
                        }
                        quoted = true;
                        openQuote = s[p];
                        openQuoteLevel = 0;
                        p++;
                    } else {
                        if (viewQt.isOpen(s[p], QUOTE_DECODED, dl)) {
                            return;
                        }
                        quoted = true;
                        openQuote = s[p];
                        openQuoteLevel = dl;
                        p++;
                    }
                    firstSkippedOptPos = -1;
                    // Skip leading whitespace/controls inside opening quote (e.g. `Bearer " REALTOKEN99"`)
                    while (p < n) {
                        nextNfaToken(view, p, subTok);
                        if (subTok.kind == TOK_SKIP
                                || (subTok.kind == TOK_NORMAL && isV1Whitespace(subTok.emitCp))) {
                            p = subTok.nextI;
                            continue;
                        }
                        break;
                    }
                }
            } else if (firstSkippedOptPos >= 0) {
                p = firstSkippedOptPos;
            }
            if (p >= n) {
                return;
            }

            scanAuthBody(scheme, schemeWordStartIdx, schemeStartIdx, p, quoted, openQuote, openQuoteLevel,
                    sepHadColonOrEq, outSpans);
        }

        private void scanAuthBody(
                String scheme,
                int schemeWordStartIdx,
                int schemeStartIdx,
                int p,
                boolean quoted,
                int openQuote,
                int openQuoteLevel,
                boolean sepHadColonOrEq,
                List<Span> outSpans
        ) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int[] lvl = view.bsLevel();
            int n = s.length;

            // O(N) monotonic watermarks prevent quadratic rescanning & allocation on repeated
            // `Bearer:` / `Bearer:\x1b[K` / `Basic:` / `Token:` / `HMAC-SHA256:` runs.
            if (!quoted) {
                if (authUnqRunStart <= p && p < authUnqRunEnd && authUnqCovered) {
                    return;
                }
                if (authQuotedRunStart <= p && p < authQuotedRunEnd && authQuotedCovered) {
                    return;
                }
            }

            int innerStart = p;
            int visLen = 0;
            boolean hasColon = false;
            boolean hasNonLower = false;
            int basicPrefixLen = 0;
            boolean basicPrefixClosed = false;
            int basicFirstNonBasicCp = 0;
            boolean basicHasUpper = false;
            boolean basicHasLower = false;
            boolean basicHasSpecial = false;
            int basicLastEndOffset = -1;

            int tokenStartOffset = -1;
            int lastTokEndOffset = -1;
            int lastNonDotEndOffset = -1;
            int trailingDots = 0;
            int rawRunEnd = p;
            boolean hadCtrlInside = false;
            boolean isBasicScheme = "basic".equals(scheme);

            while (p < n) {
                nextNfaToken(view, p, subTok);
                if (subTok.kind == TOK_SKIP) {
                    hadCtrlInside = true;
                    p = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    hadCtrlInside = true;
                    if (!subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                        int cp = subTok.emitCp;
                        if (tokenStartOffset < 0) {
                            tokenStartOffset = subTok.spanStart;
                        }
                        if (visLen < visBuf.length) {
                            visBuf[visLen] = cp;
                        }
                        visLen++;
                        if (cp == ':') {
                            hasColon = true;
                        }
                        if (!isAsciiLower(cp)) {
                            hasNonLower = true;
                        }
                        if (!basicPrefixClosed) {
                            if (isBasicTokenCp(cp)) {
                                basicPrefixLen++;
                                basicLastEndOffset = subTok.spanEnd;
                                if (isAsciiUpper(cp)) {
                                    basicHasUpper = true;
                                } else if (isAsciiLower(cp)) {
                                    basicHasLower = true;
                                } else {
                                    basicHasSpecial = true;
                                }
                            } else {
                                basicPrefixClosed = true;
                                basicFirstNonBasicCp = cp;
                            }
                        }
                        lastTokEndOffset = subTok.spanEnd;
                        if (cp == '.') {
                            trailingDots++;
                        } else {
                            trailingDots = 0;
                            lastNonDotEndOffset = subTok.spanEnd;
                        }
                        p = subTok.nextI;
                        rawRunEnd = p;
                        if (!quoted && isBasicScheme && basicPrefixClosed
                                && (basicFirstNonBasicCp != '.' || cp != '.')) {
                            break;
                        }
                        continue;
                    }
                    p = subTok.nextI;
                    rawRunEnd = p;
                    continue;
                }
                int c = subTok.emitCp;
                if (quoted) {
                    if (c == openQuote) {
                        int dl = lvl[p];
                        if (openQuoteLevel == 0) {
                            if (dl == 0 && oe[p] - os[p] == 1) {
                                break;
                            }
                            if (tokenStartOffset < 0) {
                                tokenStartOffset = os[p];
                            }
                            if (visLen < visBuf.length) {
                                visBuf[visLen] = c;
                            }
                            visLen++;
                            if (!isAsciiLower(c)) {
                                hasNonLower = true;
                            }
                            if (!basicPrefixClosed) {
                                basicPrefixClosed = true;
                                basicFirstNonBasicCp = c;
                            }
                            lastTokEndOffset = oe[p];
                            trailingDots = 0;
                            lastNonDotEndOffset = oe[p];
                            p++;
                            rawRunEnd = p;
                            continue;
                        }
                        if (dl == openQuoteLevel || (dl == 0 && oe[p] - os[p] == 1)) {
                            break;
                        }
                    }
                    if (c == '\\' && openQuoteLevel == 0) {
                        if (p + 1 < n) {
                            int escLen = 0;
                            if ((s[p + 1] == 'u' || s[p + 1] == 'U') && isNHex(s, p + 2, 4)) {
                                escLen = 6;
                            } else if ((s[p + 1] == 'x' || s[p + 1] == 'X') && isNHex(s, p + 2, 2)) {
                                escLen = 4;
                            } else if (s[p + 1] == openQuote || s[p + 1] == '\\' || s[p + 1] == '/') {
                                escLen = 2;
                            }
                            if (escLen > 0) {
                                if (tokenStartOffset < 0) {
                                    tokenStartOffset = os[p];
                                }
                                for (int k = 0; k < escLen; k++) {
                                    int ec = s[p + k];
                                    if (visLen < visBuf.length) {
                                        visBuf[visLen] = ec;
                                    }
                                    visLen++;
                                    if (!isAsciiLower(ec)) {
                                        hasNonLower = true;
                                    }
                                    if (!basicPrefixClosed) {
                                        basicPrefixClosed = true;
                                        basicFirstNonBasicCp = ec;
                                    }
                                }
                                lastTokEndOffset = oe[p + escLen - 1];
                                lastNonDotEndOffset = lastTokEndOffset;
                                trailingDots = 0;
                                p += escLen;
                                rawRunEnd = p;
                                continue;
                            }
                        }
                        break;
                    }
                    if (c <= 0x20 || c >= 0x7F) {
                        break;
                    }
                    if (tokenStartOffset < 0) {
                        tokenStartOffset = os[p];
                    }
                    if (visLen < visBuf.length) {
                        visBuf[visLen] = c;
                    }
                    visLen++;
                    if (c == ':') {
                        hasColon = true;
                    }
                    if (!isAsciiLower(c)) {
                        hasNonLower = true;
                    }
                    if (!basicPrefixClosed) {
                        if (isBasicTokenCp(c)) {
                            basicPrefixLen++;
                            basicLastEndOffset = oe[p];
                            if (isAsciiUpper(c)) {
                                basicHasUpper = true;
                            } else if (isAsciiLower(c)) {
                                basicHasLower = true;
                            } else {
                                basicHasSpecial = true;
                            }
                        } else {
                            basicPrefixClosed = true;
                            basicFirstNonBasicCp = c;
                        }
                    }
                    lastTokEndOffset = oe[p];
                    if (c == '.') {
                        trailingDots++;
                    } else {
                        trailingDots = 0;
                        lastNonDotEndOffset = oe[p];
                    }
                    p++;
                    rawRunEnd = p;
                    continue;
                }

                // Unquoted auth token scan
                if (startsWithCps(s, p, REDACTED_CPS)) {
                    if (tokenStartOffset < 0) {
                        tokenStartOffset = os[p];
                    }
                    for (int k = 0; k < REDACTED_CPS.length; k++) {
                        int rc = REDACTED_CPS[k];
                        if (visLen < visBuf.length) {
                            visBuf[visLen] = rc;
                        }
                        visLen++;
                        if (!isAsciiLower(rc)) {
                            hasNonLower = true;
                        }
                        if (!basicPrefixClosed) {
                            basicPrefixClosed = true;
                            basicFirstNonBasicCp = rc;
                        }
                    }
                    lastTokEndOffset = oe[p + REDACTED_CPS.length - 1];
                    lastNonDotEndOffset = lastTokEndOffset;
                    trailingDots = 0;
                    p += REDACTED_CPS.length;
                    rawRunEnd = p;
                    if (isBasicScheme) {
                        break;
                    }
                    continue;
                }
                if (c == '\\' && p + 1 < n && s[p + 1] == '/') {
                    if (tokenStartOffset < 0) {
                        tokenStartOffset = os[p];
                    }
                    if (visLen < visBuf.length) {
                        visBuf[visLen] = '\\';
                    }
                    visLen++;
                    if (visLen < visBuf.length) {
                        visBuf[visLen] = '/';
                    }
                    visLen++;
                    hasNonLower = true;
                    if (!basicPrefixClosed) {
                        basicPrefixClosed = true;
                        basicFirstNonBasicCp = '\\';
                    }
                    lastTokEndOffset = oe[p + 1];
                    lastNonDotEndOffset = lastTokEndOffset;
                    trailingDots = 0;
                    p += 2;
                    rawRunEnd = p;
                    if (isBasicScheme) {
                        break;
                    }
                    continue;
                }
                if (isAuthTokenCp(c)) {
                    if (tokenStartOffset < 0) {
                        tokenStartOffset = os[p];
                    }
                    if (visLen < visBuf.length) {
                        visBuf[visLen] = c;
                    }
                    visLen++;
                    if (c == ':') {
                        hasColon = true;
                    }
                    if (!isAsciiLower(c)) {
                        hasNonLower = true;
                    }
                    if (!basicPrefixClosed) {
                        if (isBasicTokenCp(c)) {
                            basicPrefixLen++;
                            basicLastEndOffset = oe[p];
                            if (isAsciiUpper(c)) {
                                basicHasUpper = true;
                            } else if (isAsciiLower(c)) {
                                basicHasLower = true;
                            } else {
                                basicHasSpecial = true;
                            }
                        } else {
                            basicPrefixClosed = true;
                            basicFirstNonBasicCp = c;
                        }
                    }
                    lastTokEndOffset = oe[p];
                    if (c == '.') {
                        trailingDots++;
                    } else {
                        trailingDots = 0;
                        lastNonDotEndOffset = oe[p];
                    }
                    p++;
                    rawRunEnd = p;
                    if (isBasicScheme && basicPrefixClosed && (basicFirstNonBasicCp != '.' || c != '.')) {
                        break;
                    }
                    continue;
                }
                break;
            }

            if (visLen == 0 || tokenStartOffset < 0 || lastTokEndOffset <= tokenStartOffset) {
                return;
            }

            // Catch CSI + space + token-fragment split (e.g. `Bearer ABCD1234\x1b[31m EFGH5678`
            // or `Bearer \x1b[K REALTOKEN99` where only a 1-3 char optional CSI preceded the space)
            if (!quoted && hadCtrlInside && p < n && (s[p] == ' ' || s[p] == '\t')) {
                int cont = p;
                while (cont < n && (s[cont] == ' ' || s[cont] == '\t')) {
                    cont++;
                }
                int fragStart = cont;
                int fragLen = 0;
                boolean hasDigit = false;
                boolean hasUpper = false;
                while (cont < n && isAuthTokenCp(s[cont])) {
                    if (isAsciiDigit(s[cont])) {
                        hasDigit = true;
                    } else if (isAsciiUpper(s[cont])) {
                        hasUpper = true;
                    }
                    fragLen++;
                    cont++;
                }
                if (fragLen >= 4 && (hasDigit || hasUpper)) {
                    int[] frag = Arrays.copyOfRange(s, fragStart, cont);
                    if (!isAuthProseWord(frag, frag.length) && !isRedactedPlaceholderToken(frag, frag.length)) {
                        if (visLen < 4) {
                            tokenStartOffset = os[fragStart];
                            visLen = 0;
                            hasColon = false;
                            hasNonLower = false;
                            basicPrefixLen = 0;
                            basicPrefixClosed = false;
                            basicFirstNonBasicCp = 0;
                            basicHasUpper = false;
                            basicHasLower = false;
                            basicHasSpecial = false;
                            basicLastEndOffset = -1;
                            for (int k = 0; k < frag.length; k++) {
                                int fc = frag[k];
                                if (visLen < visBuf.length) {
                                    visBuf[visLen] = fc;
                                }
                                visLen++;
                                if (fc == ':') {
                                    hasColon = true;
                                }
                                if (!isAsciiLower(fc)) {
                                    hasNonLower = true;
                                }
                                if (!basicPrefixClosed) {
                                    if (isBasicTokenCp(fc)) {
                                        basicPrefixLen++;
                                        basicLastEndOffset = oe[fragStart + k];
                                        if (isAsciiUpper(fc)) {
                                            basicHasUpper = true;
                                        } else if (isAsciiLower(fc)) {
                                            basicHasLower = true;
                                        } else {
                                            basicHasSpecial = true;
                                        }
                                    } else {
                                        basicPrefixClosed = true;
                                        basicFirstNonBasicCp = fc;
                                    }
                                }
                            }
                        }
                        lastTokEndOffset = oe[cont - 1];
                        lastNonDotEndOffset = lastTokEndOffset;
                        trailingDots = 0;
                    }
                }
            }

            int coreLen = visLen;
            int endOffset = lastTokEndOffset;
            if (!quoted && trailingDots > 0 && trailingDots < visLen && lastNonDotEndOffset > tokenStartOffset) {
                coreLen = visLen - trailingDots;
                endOffset = lastNonDotEndOffset;
            }

            if (!quoted && (isBasicScheme || "bearer".equals(scheme))) {
                advanceQuotesTo(schemeStartIdx);
                int coreEndIdx = rawRunEnd - trailingDots;
                if (coreEndIdx > innerStart) {
                    boolean underAuthHeader = isPrecededByAuthorizationHeader(view, schemeWordStartIdx);
                    if (!underAuthHeader && !hadCtrlInside && !sepHadColonOrEq
                            && matchQuotedParamAt(view, rawQt, viewQt, innerStart, coreEndIdx, true, null) >= 0) {
                        return;
                    }
                    if (underAuthHeader) {
                        // R3-H1: Under Authorization:/Proxy-Authorization:, allow dotted/short keys (`a.b="..."`,
                        // `a.b=SECRET`, `realm="...` unclosed or >1024 chars) even if Basic token scan stopped before '='.
                        int keyLimit = Math.min(n, innerStart + 33);
                        int eqIdx = -1;
                        for (int k = innerStart; k < keyLimit; k++) {
                            int kc = s[k];
                            if (kc == '=') {
                                eqIdx = k;
                                break;
                            }
                            if (!isAsciiAlnum(kc) && kc != '_' && kc != '-' && kc != '.') {
                                break;
                            }
                        }
                        if (eqIdx > innerStart && eqIdx + 1 < n && s[eqIdx + 1] != '=') {
                            int qEnd = matchQuotedParamAt(
                                    view, rawQt, viewQt, innerStart, eqIdx + 1, false, authParamUnclosedWm);
                            if (qEnd > tokenStartOffset) {
                                outSpans.add(new Span(tokenStartOffset, Math.max(endOffset, qEnd)));
                                return;
                            }
                            if (!startsWithCps(s, eqIdx + 1, REDACTED_CPS)) {
                                int v = eqIdx + 1;
                                int valVisLen = 0;
                                int valEndOffset = -1;
                                int valLastNonDotOffset = -1;
                                int valTrailingDots = 0;
                                while (v < n) {
                                    nextNfaToken(view, v, subTok);
                                    if (subTok.kind == TOK_SKIP) {
                                        v = subTok.nextI;
                                        continue;
                                    }
                                    if (subTok.kind == TOK_OPTIONAL) {
                                        if (!subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                                            valVisLen++;
                                            valEndOffset = subTok.spanEnd;
                                            if (subTok.emitCp == '.') {
                                                valTrailingDots++;
                                            } else {
                                                valTrailingDots = 0;
                                                valLastNonDotOffset = subTok.spanEnd;
                                            }
                                        }
                                        v = subTok.nextI;
                                        continue;
                                    }
                                    int vc = subTok.emitCp;
                                    if (isAuthTokenCp(vc)) {
                                        valVisLen++;
                                        valEndOffset = oe[v];
                                        if (vc == '.') {
                                            valTrailingDots++;
                                        } else {
                                            valTrailingDots = 0;
                                            valLastNonDotOffset = oe[v];
                                        }
                                        v++;
                                        continue;
                                    }
                                    break;
                                }
                                if (valVisLen > 0 && valEndOffset > tokenStartOffset) {
                                    int effEnd = (valTrailingDots > 0 && valTrailingDots < valVisLen
                                            && valLastNonDotOffset > tokenStartOffset)
                                            ? valLastNonDotOffset
                                            : valEndOffset;
                                    outSpans.add(new Span(tokenStartOffset, Math.max(endOffset, effEnd)));
                                    if (v > authUnqRunEnd) {
                                        authUnqRunStart = innerStart;
                                        authUnqRunEnd = v;
                                        authUnqCovered = true;
                                    }
                                    return;
                                }
                            }
                        }
                    }
                }
            }

            boolean emittedFullRun = false;
            switch (scheme) {
                case "basic" -> {
                    int effBasicLen = Math.min(basicPrefixLen, coreLen);
                    if (effBasicLen == coreLen) {
                        if (looksLikeBasicToken(visBuf, coreLen, basicHasUpper, basicHasLower, basicHasSpecial)) {
                            outSpans.add(new Span(tokenStartOffset, endOffset));
                            emittedFullRun = true;
                        }
                    } else if (effBasicLen > 0 && isBasicTrailingDelimiter(basicFirstNonBasicCp)
                            && looksLikeBasicToken(visBuf, effBasicLen, basicHasUpper, basicHasLower, basicHasSpecial)) {
                        int basicEndOffset = (basicLastEndOffset > tokenStartOffset) ? basicLastEndOffset : endOffset;
                        outSpans.add(new Span(tokenStartOffset, basicEndOffset));
                    }
                }
                case "hmac" -> {
                    if (!isRedactedPlaceholderToken(visBuf, coreLen)
                            && !isAuthProseWord(visBuf, coreLen)
                            && (hasColon || coreLen >= 6)) {
                        outSpans.add(new Span(tokenStartOffset, endOffset));
                        emittedFullRun = true;
                    }
                }
                default -> {
                    if (looksLikeBearerToken(visBuf, coreLen, hasNonLower)) {
                        outSpans.add(new Span(tokenStartOffset, endOffset));
                        emittedFullRun = true;
                    }
                }
            }

            if (emittedFullRun) {
                if (!quoted && p > authUnqRunEnd) {
                    authUnqRunStart = innerStart;
                    authUnqRunEnd = p;
                    authUnqCovered = true;
                } else if (quoted && p > authQuotedRunEnd) {
                    authQuotedRunStart = innerStart;
                    authQuotedRunEnd = p;
                    authQuotedCovered = true;
                }
            }
        }

        private int skipDecoyAuthWrappers(int p) {
            int[] s = view.cps();
            int[] lvl = view.bsLevel();
            int n = s.length;
            lastDecoyOptPos = -1;
            if (authDecoyRunStart <= p && p < authDecoyRunEnd) {
                return authDecoyRunEnd;
            }
            int start = p;
            while (p < n) {
                boolean skipped = false;
                // Empty or whitespace-only quote pair (`""`, `''`, `"   "`, `'   '`) followed by separator
                if (s[p] == '"' || s[p] == '\'') {
                    int qChar = s[p];
                    int closePos = p + 1;
                    while (closePos < n && isV1Whitespace(s[closePos])) {
                        closePos++;
                    }
                    if (closePos < n && s[closePos] == qChar) {
                        int dl0 = lvl[p];
                        int dl1 = lvl[closePos];
                        if (dl0 == dl1) {
                            advanceQuotesTo(p);
                            int qKind = dl0 > 0 ? QUOTE_DECODED : QUOTE_RAW;
                            if (!viewQt.isOpen(qChar, qKind, dl0) && (dl0 > 0 || !rawQt.isOpen(qChar, QUOTE_RAW, 0))) {
                                int after = advanceAuthSeparators(closePos + 1);
                                if (after > closePos + 1 && after < n) {
                                    p = after;
                                    skipped = true;
                                }
                            }
                        }
                    }
                }
                if (skipped) {
                    if (lastDecoyOptPos >= 0) {
                        break;
                    }
                    continue;
                }
                // Wrapped repeated scheme (`"Bearer"`, `'Bearer'`, `(Bearer)`) followed by separator
                if (s[p] == '"' || s[p] == '\'' || s[p] == '(') {
                    int closeChar = s[p] == '(' ? ')' : s[p];
                    int wordStart = p + 1;
                    while (wordStart < n && isV1Whitespace(s[wordStart])) {
                        wordStart++;
                    }
                    int wordEnd = wordStart;
                    while (wordEnd < n && (isAsciiAlpha(s[wordEnd]) || s[wordEnd] == '-' || isAsciiDigit(s[wordEnd]))) {
                        wordEnd++;
                    }
                    int closePos = wordEnd;
                    while (closePos < n && isV1Whitespace(s[closePos])) {
                        closePos++;
                    }
                    if (wordEnd > wordStart && closePos < n && s[closePos] == closeChar
                            && (s[p] == '(' || lvl[p] == lvl[closePos])) {
                        String inner = cpsToAsciiLower(s, wordStart, wordEnd);
                        if ("bearer".equals(inner) || "basic".equals(inner)
                                || "token".equals(inner) || "hmac-sha256".equals(inner)) {
                            int after = advanceAuthSeparators(closePos + 1);
                            if (after > closePos + 1 && after < n) {
                                p = after;
                                skipped = true;
                            }
                        }
                    }
                }
                if (!skipped || lastDecoyOptPos >= 0) {
                    break;
                }
            }
            if (lastDecoyOptPos < 0 && p > start && p > authDecoyRunEnd) {
                authDecoyRunStart = start;
                authDecoyRunEnd = p;
            }
            return p;
        }

        private int advanceAuthSeparators(int start) {
            int n = view.cps().length;
            int pos = start;
            boolean sawRealSep = false;
            int firstOptAfterSep = -1;
            lastDecoyOptPos = -1;
            while (pos < n) {
                nextNfaToken(view, pos, subTok);
                if (subTok.kind == TOK_SKIP) {
                    pos = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_OPTIONAL) {
                    if (!subTok.parameterlessSgr && (subTok.emitCp == ':' || subTok.emitCp == '=')) {
                        if (firstOptAfterSep >= 0) {
                            // R3-C2: Preserve ANSI-split token starting at firstOptAfterSep.
                            break;
                        }
                        sawRealSep = true;
                        pos = subTok.nextI;
                        continue;
                    }
                    if (sawRealSep && firstOptAfterSep < 0
                            && !subTok.parameterlessSgr && isAuthTokenCp(subTok.emitCp)) {
                        firstOptAfterSep = pos;
                    }
                    pos = subTok.nextI;
                    continue;
                }
                if (subTok.kind == TOK_NORMAL
                        && (isAuthSeparator(subTok.emitCp) || subTok.emitCp == ':' || subTok.emitCp == '=')) {
                    if (firstOptAfterSep >= 0) {
                        // R3-C2: Break on separator after ANSI-split token (e.g. `Bearer "" \x1b[A...\x1b[H ok`).
                        break;
                    }
                    sawRealSep = true;
                    pos = subTok.nextI;
                    continue;
                }
                break;
            }
            if (!sawRealSep) {
                return start;
            }
            if (pos < n && (view.cps()[pos] == '"' || view.cps()[pos] == '\'' || view.cps()[pos] == '(')) {
                lastDecoyOptPos = firstOptAfterSep;
                return pos;
            }
            return firstOptAfterSep >= 0 ? firstOptAfterSep : pos;
        }
    }

    private static void scanViewShiftOr(MappedView rawView, MappedView view, List<Span> outSpans) {
        int n = view.cps().length;
        if (n == 0) {
            return;
        }

        ShiftOrScanner sc = new ShiftOrScanner(rawView, view);
        int[] masks = new int[NUM_SHIFT_OR_PATTERNS];
        int activePats = 0;
        int[][] starts = new int[NUM_SHIFT_OR_PATTERNS][12];
        int[][] startViewIdxs = new int[NUM_SHIFT_OR_PATTERNS][12];
        int[][] leadQuotes = new int[NUM_SHIFT_OR_PATTERNS][12];
        int[] keepStarts = new int[12];
        int[] keepViewIdxs = new int[12];
        int[] keepQuotes = new int[12];
        NfToken tok = new NfToken();

        boolean sawSkipGap = false;
        int prevNormalCp = 0;
        boolean prevNormalWasAlnum = false;
        boolean prevNormalWasWord = false;
        boolean prevJustCompletedAuth = false;

        for (int i = 0; i < n; ) {
            nextNfaToken(view, i, tok);
            if (tok.kind == TOK_SKIP) {
                sawSkipGap = true;
                i = tok.nextI;
                continue;
            }

            int lc = tok.emitCp;
            if (lc >= 'A' && lc <= 'Z') {
                lc += 32;
            }

            boolean completedAuthHere = false;

            if (tok.kind == TOK_NORMAL) {
                if (lc >= 128) {
                    int clear = activePats;
                    while (clear != 0) {
                        int p = Integer.numberOfTrailingZeros(clear);
                        clear &= clear - 1;
                        masks[p] = 0;
                    }
                    activePats = 0;
                } else {
                    int todo = activePats | START_PAT_MASK[lc];
                    if (todo != 0) {
                        boolean allowCredOrV1 = sawSkipGap || !prevNormalWasAlnum;
                        boolean allowAuth = sawSkipGap || !prevNormalWasWord || prevJustCompletedAuth;
                        int nextActive = 0;
                        while (todo != 0) {
                            int p = Integer.numberOfTrailingZeros(todo);
                            int pBit = 1 << p;
                            todo &= todo - 1;
                            ShiftOrPattern pat = SHIFT_OR_PATTERNS[p];
                            int cm = pat.charMask[lc];
                            if (cm == 0) {
                                masks[p] = 0;
                                continue;
                            }
                            int oldMask = masks[p];
                            int shifted = (oldMask << 1) & cm;
                            for (int k = pat.length - 1; k >= 1; k--) {
                                if ((shifted & (1 << k)) != 0) {
                                    starts[p][k] = starts[p][k - 1];
                                    startViewIdxs[p][k] = startViewIdxs[p][k - 1];
                                    if (pat.kind == PAT_V1) {
                                        leadQuotes[p][k] = leadQuotes[p][k - 1];
                                    }
                                }
                            }
                            if ((cm & 1) != 0) {
                                boolean allow0 = (pat.kind == PAT_AUTH) ? allowAuth : allowCredOrV1;
                                if (allow0) {
                                    shifted |= 1;
                                    starts[p][0] = tok.spanStart;
                                    startViewIdxs[p][0] = i;
                                    if (pat.kind == PAT_V1) {
                                        leadQuotes[p][0] = (!sawSkipGap && (prevNormalCp == '"' || prevNormalCp == '\''))
                                                ? prevNormalCp
                                                : 0;
                                    }
                                }
                            }
                            masks[p] = shifted;
                            if (shifted != 0) {
                                nextActive |= pBit;
                            }

                            if ((shifted & pat.acceptBit) != 0) {
                                int lastBit = pat.length - 1;
                                if (pat.kind == PAT_CRED) {
                                    sc.scanCredBody(starts[p][lastBit], tok.nextI, outSpans);
                                } else if (pat.kind == PAT_AUTH) {
                                    completedAuthHere = true;
                                    sc.scanAuthValue(pat.scheme, startViewIdxs[p][lastBit], i, tok.nextI, outSpans);
                                } else {
                                    sc.scanV1Value(tok.nextI, leadQuotes[p][lastBit], outSpans);
                                }
                            }
                        }
                        activePats = nextActive;
                    }
                }

                sawSkipGap = false;
                prevNormalCp = tok.emitCp;
                prevNormalWasAlnum = isAsciiAlnum(tok.emitCp);
                prevNormalWasWord = isAsciiAlnum(tok.emitCp) || tok.emitCp == '_';
                prevJustCompletedAuth = completedAuthHere;
                i = tok.nextI;
                continue;
            }

            // TOK_OPTIONAL: union of skip branch (keep oldMask unchanged) and keep branch (advance by lc).
            if (lc < 128) {
                int todo = (activePats & ANY_PAT_MASK[lc]) | START_PAT_MASK[lc];
                while (todo != 0) {
                    int p = Integer.numberOfTrailingZeros(todo);
                    int pBit = 1 << p;
                    todo &= todo - 1;
                    ShiftOrPattern pat = SHIFT_OR_PATTERNS[p];
                    int cm = pat.charMask[lc];
                    int oldMask = masks[p];
                    int keepMask = (oldMask << 1) & cm;
                    for (int k = pat.length - 1; k >= 1; k--) {
                        if ((keepMask & (1 << k)) != 0) {
                            keepStarts[k] = starts[p][k - 1];
                            keepViewIdxs[k] = startViewIdxs[p][k - 1];
                            if (pat.kind == PAT_V1) {
                                keepQuotes[k] = leadQuotes[p][k - 1];
                            }
                        }
                    }
                    if ((cm & 1) != 0) {
                        keepMask |= 1;
                        keepStarts[0] = tok.spanStart;
                        keepViewIdxs[0] = i;
                        if (pat.kind == PAT_V1) {
                            if (tok.prevQuoteHint != 0) {
                                keepQuotes[0] = tok.prevQuoteHint;
                            } else if (!sawSkipGap && (prevNormalCp == '"' || prevNormalCp == '\'')) {
                                keepQuotes[0] = prevNormalCp;
                            } else {
                                keepQuotes[0] = 0;
                            }
                        }
                    }
                    int newMask = oldMask | keepMask;
                    for (int k = 0; k < pat.length; k++) {
                        int bit = 1 << k;
                        boolean inOld = (oldMask & bit) != 0;
                        boolean inKeep = (keepMask & bit) != 0;
                        if (inKeep && !inOld) {
                            starts[p][k] = keepStarts[k];
                            startViewIdxs[p][k] = keepViewIdxs[k];
                            if (pat.kind == PAT_V1) {
                                leadQuotes[p][k] = keepQuotes[k];
                            }
                        } else if (inKeep) {
                            if (keepStarts[k] < starts[p][k]) {
                                starts[p][k] = keepStarts[k];
                                startViewIdxs[p][k] = keepViewIdxs[k];
                            }
                            if (pat.kind == PAT_V1 && leadQuotes[p][k] == 0 && keepQuotes[k] != 0) {
                                leadQuotes[p][k] = keepQuotes[k];
                            }
                        }
                    }
                    masks[p] = newMask;
                    if (newMask != 0) {
                        activePats |= pBit;
                    }

                    if ((keepMask & pat.acceptBit) != 0) {
                        int lastBit = pat.length - 1;
                        if (pat.kind == PAT_CRED) {
                            sc.scanCredBody(keepStarts[lastBit], tok.nextI, outSpans);
                        } else if (pat.kind == PAT_AUTH) {
                            completedAuthHere = true;
                            sc.scanAuthValue(pat.scheme, keepViewIdxs[lastBit], i, tok.nextI, outSpans);
                        } else {
                            sc.scanV1Value(tok.nextI, keepQuotes[lastBit], outSpans);
                        }
                    }
                }
            }

            sawSkipGap = true;
            prevNormalWasAlnum = false;
            prevNormalWasWord = false;
            prevJustCompletedAuth = completedAuthHere;
            i = tok.nextI;
        }
    }

    // Multi-word Optional-CSI Shift-Or NFA for explicit caller secrets up to MAX_EXPLICIT_CSI_PATTERN_LEN
    // (covers all secrets up to MAX_SECRET_LENGTH=512 and their percent-encoded expansions) when ANSI is present.
    private static void scanExplicitOptionalCsi(MappedView view, int[][] patterns, List<Span> outSpans) {
        int n = view.cps().length;
        if (n == 0 || patterns == null || patterns.length == 0) {
            return;
        }
        boolean hasAnsi = false;
        for (int cp : view.cps()) {
            if (cp == 0x1B || cp == 0x9B) {
                hasAnsi = true;
                break;
            }
        }
        if (!hasAnsi) {
            return;
        }
        NfToken tok = new NfToken();
        for (int[] pat : patterns) {
            int m = pat.length;
            if (m < MIN_EXPLICIT_SECRET_LENGTH || m > MAX_EXPLICIT_CSI_PATTERN_LEN) {
                continue;
            }
            int words = (m + 63) >>> 6;
            int acceptWord = (m - 1) >>> 6;
            long acceptMask = 1L << ((m - 1) & 63);
            Map<Integer, long[]> charMasks = new HashMap<>(Math.min(m * 2, 128));
            for (int k = 0; k < m; k++) {
                long[] maskArr = charMasks.computeIfAbsent(pat[k], ignored -> new long[words]);
                maskArr[k >>> 6] |= (1L << (k & 63));
            }

            long[] state = new long[words];
            long[] shifted = new long[words];
            int[] starts = new int[m];
            int[] keepStarts = new int[m];

            for (int i = 0; i < n; ) {
                nextNfaToken(view, i, tok);
                if (tok.kind == TOK_SKIP) {
                    i = tok.nextI;
                    continue;
                }
                long[] cm = charMasks.get(tok.emitCp);
                if (tok.kind == TOK_NORMAL) {
                    if (cm == null) {
                        Arrays.fill(state, 0L);
                    } else {
                        for (int w = words - 1; w >= 0; w--) {
                            long carry = (w == 0) ? 1L : (state[w - 1] >>> 63);
                            long nextWord = ((state[w] << 1) | carry) & cm[w];
                            shifted[w] = nextWord;
                            long rem = nextWord;
                            while (rem != 0L) {
                                int bit = 63 - Long.numberOfLeadingZeros(rem);
                                rem ^= (1L << bit);
                                int k = (w << 6) | bit;
                                starts[k] = (k == 0) ? tok.spanStart : starts[k - 1];
                            }
                        }
                        System.arraycopy(shifted, 0, state, 0, words);
                        if ((state[acceptWord] & acceptMask) != 0L) {
                            outSpans.add(new Span(starts[m - 1], tok.spanEnd));
                        }
                    }
                } else if (cm != null) {
                    for (int w = words - 1; w >= 0; w--) {
                        long carry = (w == 0) ? 1L : (state[w - 1] >>> 63);
                        long keepWord = ((state[w] << 1) | carry) & cm[w];
                        shifted[w] = keepWord;
                        long rem = keepWord;
                        while (rem != 0L) {
                            int bit = 63 - Long.numberOfLeadingZeros(rem);
                            rem ^= (1L << bit);
                            int k = (w << 6) | bit;
                            keepStarts[k] = (k == 0) ? tok.spanStart : starts[k - 1];
                        }
                    }
                    for (int w = 0; w < words; w++) {
                        long keepWord = shifted[w];
                        long oldWord = state[w];
                        long rem = keepWord;
                        while (rem != 0L) {
                            int bit = Long.numberOfTrailingZeros(rem);
                            long bitMask = 1L << bit;
                            rem ^= bitMask;
                            int k = (w << 6) | bit;
                            if ((oldWord & bitMask) == 0L || keepStarts[k] < starts[k]) {
                                starts[k] = keepStarts[k];
                            }
                        }
                        state[w] = oldWord | keepWord;
                    }
                    if ((shifted[acceptWord] & acceptMask) != 0L) {
                        outSpans.add(new Span(keepStarts[m - 1], tok.spanEnd));
                    }
                }
                i = tok.nextI;
            }
        }
    }

    // -------------------------------------------------------------------------
    // O(N) Aho-Corasick explicit secret matcher
    // -------------------------------------------------------------------------

    private static final class AcNode {
        Map<Integer, Integer> next;
        int fail;
        List<Integer> outLens;
    }

    private static final class AhoCorasick {
        private final List<AcNode> nodes = new ArrayList<>();

        private AhoCorasick() {
            nodes.add(new AcNode());
        }

        static AhoCorasick build(int[][] patterns) {
            if (patterns == null || patterns.length == 0) {
                return null;
            }
            AhoCorasick ac = new AhoCorasick();
            for (int[] pat : patterns) {
                if (pat.length == 0) {
                    continue;
                }
                int cur = 0;
                for (int cp : pat) {
                    AcNode node = ac.nodes.get(cur);
                    if (node.next == null) {
                        node.next = new HashMap<>(4);
                    }
                    Integer nxt = node.next.get(cp);
                    if (nxt == null) {
                        nxt = ac.nodes.size();
                        ac.nodes.add(new AcNode());
                        node.next.put(cp, nxt);
                    }
                    cur = nxt;
                }
                AcNode endNode = ac.nodes.get(cur);
                if (endNode.outLens == null) {
                    endNode.outLens = new ArrayList<>(1);
                }
                endNode.outLens.add(pat.length);
            }

            ArrayDeque<Integer> q = new ArrayDeque<>();
            AcNode root = ac.nodes.get(0);
            if (root.next != null) {
                for (int child : root.next.values()) {
                    ac.nodes.get(child).fail = 0;
                    q.add(child);
                }
            }
            while (!q.isEmpty()) {
                int u = q.poll();
                AcNode uNode = ac.nodes.get(u);
                if (uNode.next == null) {
                    continue;
                }
                for (Map.Entry<Integer, Integer> e : uNode.next.entrySet()) {
                    int cp = e.getKey();
                    int v = e.getValue();
                    int f = uNode.fail;
                    while (f != 0 && (ac.nodes.get(f).next == null || !ac.nodes.get(f).next.containsKey(cp))) {
                        f = ac.nodes.get(f).fail;
                    }
                    Map<Integer, Integer> fNext = ac.nodes.get(f).next;
                    int target = (fNext != null && fNext.containsKey(cp) && fNext.get(cp) != v) ? fNext.get(cp) : 0;
                    ac.nodes.get(v).fail = target;
                    List<Integer> failOuts = ac.nodes.get(target).outLens;
                    if (failOuts != null && !failOuts.isEmpty()) {
                        AcNode vNode = ac.nodes.get(v);
                        if (vNode.outLens == null) {
                            vNode.outLens = new ArrayList<>(failOuts.size());
                        }
                        vNode.outLens.addAll(failOuts);
                    }
                    q.add(v);
                }
            }
            return ac;
        }

        void collectSpans(MappedView view, List<Span> outSpans) {
            int[] s = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int state = 0;
            for (int i = 0; i < s.length; i++) {
                int cp = s[i];
                while (state != 0 && (nodes.get(state).next == null || !nodes.get(state).next.containsKey(cp))) {
                    state = nodes.get(state).fail;
                }
                Map<Integer, Integer> nextMap = nodes.get(state).next;
                if (nextMap != null) {
                    Integer nxt = nextMap.get(cp);
                    if (nxt != null) {
                        state = nxt;
                    }
                }
                List<Integer> outs = nodes.get(state).outLens;
                if (outs != null) {
                    for (int pLen : outs) {
                        int startIdx = i - pLen + 1;
                        if (startIdx >= 0) {
                            outSpans.add(new Span(os[startIdx], oe[i]));
                        }
                    }
                }
            }
        }
    }

    private static int[][] expandExplicitSecrets(Collection<String> secrets) {
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        for (String raw : secrets) {
            if (raw == null || raw.isEmpty()) {
                continue;
            }
            List<String> baseVariants = new ArrayList<>(4);
            baseVariants.add(raw);
            String trimmed = raw.trim();
            if (!trimmed.equals(raw)) {
                baseVariants.add(trimmed);
            }
            String lf = raw.replace("\r\n", "\n").replace("\r", "\n");
            if (!lf.equals(raw)) {
                baseVariants.add(lf);
            }
            if (containsControlChar(raw) || containsUnpairedSurrogate(raw)) {
                String scrubbed = scrubControlChars(raw);
                if (!scrubbed.equals(raw)) {
                    baseVariants.add(scrubbed);
                }
            }
            for (String base : baseVariants) {
                addExpandedSecret(base, seen);
            }
        }
        if (seen.isEmpty()) {
            return null;
        }
        List<String> sorted = new ArrayList<>(seen);
        sorted.sort(Comparator.comparingInt(String::length).reversed().thenComparing(Comparator.naturalOrder()));
        int[][] out = new int[sorted.size()][];
        for (int i = 0; i < sorted.size(); i++) {
            out[i] = sorted.get(i).codePoints().toArray();
        }
        return out;
    }

    private static void addExpandedSecret(String base, Set<String> seen) {
        if (base == null || base.codePointCount(0, base.length()) < MIN_EXPLICIT_SECRET_LENGTH) {
            return;
        }
        if (REDACTED_UPPER.contains(base.toUpperCase(Locale.ROOT))) {
            return;
        }
        addCandidate(base, seen);
        if (base.indexOf('/') >= 0) {
            addCandidate(base.replace("/", "\\/"), seen);
        }
        if (!containsUnpairedSurrogate(base)) {
            byte[] utf8 = base.getBytes(StandardCharsets.UTF_8);
            String pctUpper = PaymosCheckoutUrl.rfc3986EncodeBytes(utf8, true);
            String pctLower = PaymosCheckoutUrl.rfc3986EncodeBytes(utf8, false);
            addCandidate(pctUpper, seen);
            addCandidate(pctLower, seen);
            addCandidate(PaymosCheckoutUrl.rfc3986EncodeBytes(pctUpper.getBytes(StandardCharsets.UTF_8), true), seen);
        }
    }

    private static void addCandidate(String cand, Set<String> seen) {
        if (cand == null || cand.codePointCount(0, cand.length()) < MIN_EXPLICIT_SECRET_LENGTH) {
            return;
        }
        if (REDACTED_UPPER.contains(cand.toUpperCase(Locale.ROOT))) {
            return;
        }
        seen.add(cand);
    }

    private static List<Span> collectAllSpansAcrossViews(
            List<MappedView> views,
            AhoCorasick ac,
            int[][] expandedExplicit
    ) {
        if (views.isEmpty()) {
            return List.of();
        }
        MappedView rawView = views.get(0);
        List<Span> spans = new ArrayList<>();
        for (MappedView v : views) {
            if (ac != null) {
                ac.collectSpans(v, spans);
                PassResult stripped = buildExplicitStrippedView(v);
                if (stripped.changed()) {
                    ac.collectSpans(stripped.view(), spans);
                }
                scanExplicitOptionalCsi(v, expandedExplicit, spans);
            }
            scanViewShiftOr(rawView, v, spans);

            // R2-C1: Whenever ANSI/C1 CSI introducers appear, also scan the O(N) introducer-stripped
            // SGR-clean view so non-SGR CSI param/intermediate bytes cannot swallow prefixes or secrets.
            PassResult introClean = buildIntroducerStrippedSgrCleanView(v);
            if (introClean.changed()) {
                MappedView cleanView = introClean.view();
                if (ac != null) {
                    ac.collectSpans(cleanView, spans);
                    scanExplicitOptionalCsi(cleanView, expandedExplicit, spans);
                }
                scanViewShiftOr(rawView, cleanView, spans);
            }
        }
        return spans;
    }

    private static String applySpans(String input, List<Span> spans) {
        spans.sort(Comparator.comparingInt(Span::start).thenComparingInt(Span::end));
        List<Span> merged = new ArrayList<>(spans.size());
        for (Span s : spans) {
            int start = s.start();
            int end = s.end();
            if (start < 0 || end <= start || end > input.length()) {
                continue;
            }
            // Absorb preceding bare ESC / C1 CSI / incomplete introducer to prevent \x1b[R CSI fusion
            start = absorbPrecedingBareEsc(input, start);
            if (merged.isEmpty()) {
                merged.add(new Span(start, end));
            } else {
                Span last = merged.get(merged.size() - 1);
                if (start <= last.end()) {
                    merged.set(merged.size() - 1, new Span(last.start(), Math.max(last.end(), end)));
                } else {
                    merged.add(new Span(start, end));
                }
            }
        }
        if (merged.isEmpty()) {
            return input;
        }
        StringBuilder out = new StringBuilder(input.length());
        int cursor = 0;
        for (Span s : merged) {
            out.append(input, cursor, s.start());
            out.append(REDACTED);
            cursor = s.end();
        }
        out.append(input, cursor, input.length());
        return out.toString();
    }

    private static int absorbPrecedingBareEsc(String input, int start) {
        int s = start;
        while (s > 0) {
            char prev = input.charAt(s - 1);
            if (prev == 0x1B || prev == 0x9B) {
                s--;
                continue;
            }
            if ((prev == '[' || prev == '(' || prev == ' ') && s >= 2 && input.charAt(s - 2) == 0x1B) {
                s -= 2;
                continue;
            }
            break;
        }
        return s;
    }

    // -------------------------------------------------------------------------
    // RFC 9110 challenge & English contraction helpers
    // -------------------------------------------------------------------------

    /**
     * Unified RFC 9110 quoted parameter matcher (R2-H1): returns the closing quote's exact
     * {@code origEnds} offset when matched, or {@code -1} when not matched.
     *
     * <p>When {@code requireChallengeParamName} is {@code true} (non-Authorization challenge
     * preservation), enforces strict RFC 9110 challenge parameter names, {@code <= 128} value
     * length, and strict boundary rules. When {@code false} (redacting quoted params under an
     * {@code Authorization:} / {@code Proxy-Authorization:} header), matches any safe ASCII
     * key name (including short/dotted keys like {@code id=}, {@code k=}) with identical escape
     * and decoded-quote level tracking so interior {@code \"} can never truncate redaction.
     */
    private static int matchQuotedParamAt(
            MappedView view,
            QuoteTracker rawQt,
            QuoteTracker viewQt,
            int tokStart,
            int coreEnd,
            boolean requireChallengeParamName,
            int[] unclosedWm
    ) {
        int[] s = view.cps();
        int[] oe = view.origEnds();
        int[] lvl = view.bsLevel();
        int n = s.length;

        int maxKeyLen = requireChallengeParamName ? MAX_CHALLENGE_PARAM_LEN : 32;
        int limit = Math.min(coreEnd, tokStart + maxKeyLen + 1);
        int eqIdx = -1;
        for (int k = tokStart; k < limit; k++) {
            if (s[k] == '=') {
                eqIdx = k;
                break;
            }
        }
        if (eqIdx <= tokStart || (eqIdx + 1 < n && s[eqIdx + 1] == '=')) {
            return -1;
        }
        if (requireChallengeParamName) {
            String paramName = cpsToAsciiLower(s, tokStart, eqIdx);
            if (!CHALLENGE_PARAM_NAMES.contains(paramName)) {
                return -1;
            }
        } else {
            for (int k = tokStart; k < eqIdx; k++) {
                int kc = s[k];
                if (!isAsciiAlnum(kc) && kc != '_' && kc != '-' && kc != '.') {
                    return -1;
                }
            }
        }
        if (eqIdx + 1 < coreEnd) {
            // Never exempt unquoted challenge values (e.g. `Authorization: Basic realm=SECRETTOKEN99`).
            return -1;
        }
        if (coreEnd >= n) {
            return -1;
        }

        int q;
        int escLvl = 0;
        int decLvl = 0;
        int valStart;
        int ch = s[coreEnd];
        if (ch == '\\') {
            int bsEnd = coreEnd;
            while (bsEnd < n && s[bsEnd] == '\\') {
                bsEnd++;
            }
            int k = bsEnd - coreEnd;
            if ((k & 1) == 1 && bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'')) {
                q = s[bsEnd];
                escLvl = Integer.numberOfTrailingZeros(k + 1);
                valStart = bsEnd + 1;
            } else {
                return -1;
            }
        } else if (ch == '"' || ch == '\'') {
            q = ch;
            if (lvl[coreEnd] > 0) {
                decLvl = lvl[coreEnd];
                valStart = coreEnd + 1;
            } else {
                if (requireChallengeParamName
                        && (rawQt.isOpen(q, QUOTE_RAW, 0) || viewQt.isOpen(q, QUOTE_RAW, 0))) {
                    return -1;
                }
                valStart = coreEnd + 1;
            }
        } else {
            return -1;
        }

        if (requireChallengeParamName && escLvl > 0 && viewQt.isOpen(q, QUOTE_ESCAPED, escLvl)) {
            return -1;
        }
        if (requireChallengeParamName && decLvl > 0 && viewQt.isOpen(q, QUOTE_DECODED, decLvl)) {
            return -1;
        }
        if (valStart >= n || (requireChallengeParamName && isChallengeValueBadStart(s[valStart]))) {
            return -1;
        }
        if (!requireChallengeParamName && startsWithCps(s, valStart, REDACTED_CPS)) {
            return -1;
        }
        // R3-H1: O(1) monotonic watermark for repeated unclosed quoted params on the same line under Authorization:.
        if (!requireChallengeParamName && unclosedWm != null
                && unclosedWm[0] <= valStart && valStart < unclosedWm[1]) {
            return oe[unclosedWm[1] - 1];
        }

        int scanLimit = requireChallengeParamName ? Math.min(n, valStart + MAX_CHALLENGE_VALUE_LEN) : n;
        int foundClose = -1;
        int afterClose = -1;
        int p = valStart;
        for (; p < scanLimit; ) {
            int c = s[p];
            if (requireChallengeParamName) {
                if (c <= 0x1F || c >= 0x7F || c == '{' || c == '}' || c == '[' || c == ']') {
                    return -1;
                }
            } else if (c == '\n' || c == '\r') {
                break;
            }
            if (escLvl > 0) {
                if (c == q) {
                    if (requireChallengeParamName) {
                        return -1;
                    }
                    break;
                }
                if (c == '\\') {
                    int bsEnd = p;
                    while (bsEnd < n && s[bsEnd] == '\\') {
                        bsEnd++;
                    }
                    int k = bsEnd - p;
                    if (bsEnd < n && s[bsEnd] == q) {
                        if ((k & 1) == 0) {
                            if (requireChallengeParamName) {
                                return -1;
                            }
                            p = bsEnd + 1;
                            continue;
                        }
                        int cLvl = Integer.numberOfTrailingZeros(k + 1);
                        if (cLvl == escLvl) {
                            foundClose = p;
                            afterClose = bsEnd + 1;
                            break;
                        }
                        if (cLvl < escLvl) {
                            if (requireChallengeParamName) {
                                return -1;
                            }
                            break;
                        }
                        p = bsEnd + 1;
                        continue;
                    }
                    p = bsEnd + ((k & 1) == 1 && bsEnd < n ? 1 : 0);
                    continue;
                }
            } else if (decLvl > 0) {
                if (c == q) {
                    if (lvl[p] == decLvl) {
                        foundClose = p;
                        afterClose = p + 1;
                        break;
                    }
                    if (lvl[p] < decLvl) {
                        if (requireChallengeParamName) {
                            return -1;
                        }
                        break;
                    }
                }
            } else {
                if (c == '\\') {
                    if (p + 1 < n) {
                        p += 2;
                        continue;
                    }
                    if (requireChallengeParamName) {
                        return -1;
                    }
                    p++;
                    break;
                }
                if (c == q && lvl[p] == 0) {
                    foundClose = p;
                    afterClose = p + 1;
                    break;
                }
            }
            p++;
        }

        if (foundClose > valStart && afterClose > 0) {
            if (requireChallengeParamName
                    && afterClose < n
                    && !isChallengeAfterCloseOk(s[afterClose])
                    && !((escLvl > 0 || decLvl > 0) && s[afterClose] == '\\')) {
                return -1;
            }
            return oe[afterClose - 1];
        }
        if (!requireChallengeParamName && p > valStart) {
            // R3-H1: Fail closed on unclosed (or >1024-char) quoted credentials under Authorization:/Proxy-Authorization:.
            if (unclosedWm != null && p > unclosedWm[1]) {
                unclosedWm[0] = valStart;
                unclosedWm[1] = p;
            }
            return oe[p - 1];
        }
        return -1;
    }

    /**
     * Bounded O(1) backward lookback detecting {@code Authorization:} / {@code Proxy-Authorization:}
     * header context before an auth scheme, skipping C0/C1 controls and ANSI CSI/ESC sequences (R2-H1).
     */
    private static boolean isPrecededByAuthorizationHeader(MappedView view, int schemeWordStartIdx) {
        int[] s = view.cps();
        int p = schemeWordStartIdx - 1;
        int steps = 0;
        boolean sawColonOrEq = false;
        while (p >= 0 && steps < 128) {
            int c = s[p];
            if (c == '\n' || c == '\r' || c == ';' || c == ',' || c == '{' || c == '}') {
                return false;
            }
            if (c == ':' || c == '=') {
                sawColonOrEq = true;
                p--;
                steps++;
                continue;
            }
            if (c == ' ' || c == '\t' || c == '"' || c == '\'' || c == '\\') {
                p--;
                steps++;
                continue;
            }
            // Skip lone C0/C1 controls (e.g. NUL \x00) and DEL
            if (c <= 0x1F || (c >= 0x7F && c <= 0x9F)) {
                p--;
                steps++;
                continue;
            }
            // Skip complete 7-bit/C1 CSI sequences backwards (e.g. \x1b[31m, \x1b[0m, \x9b0m)
            if (c >= 0x40 && c <= 0x7E) {
                int csiStart = findPrecedingCsiStart(s, p);
                if (csiStart >= 0) {
                    steps += (p - csiStart) + 1;
                    p = csiStart - 1;
                    continue;
                }
            }
            // Skip 2-byte ESC sequence backwards (e.g. \x1b0)
            if (c >= 0x30 && c <= 0x7E && p >= 1 && s[p - 1] == 0x1B && is2ByteEcma48Esc(c)) {
                p -= 2;
                steps += 2;
                continue;
            }
            break;
        }
        if (!sawColonOrEq || p < 0) {
            return false;
        }
        int nameEnd = p + 1;
        int nameStart = p;
        while (nameStart > 0 && (nameEnd - nameStart) < 32) {
            int prev = s[nameStart - 1];
            if (isAsciiAlnum(prev) || prev == '-' || prev == '_') {
                nameStart--;
            } else {
                break;
            }
        }
        String headerName = cpsToAsciiLower(s, nameStart, nameEnd);
        return "authorization".equals(headerName)
                || "proxy-authorization".equals(headerName)
                || "http_authorization".equals(headerName)
                || "http_proxy_authorization".equals(headerName);
    }

    private static int findPrecedingCsiStart(int[] s, int finIdx) {
        int q = finIdx - 1;
        int lim = Math.max(0, finIdx - 32);
        while (q >= lim && s[q] >= 0x20 && s[q] <= 0x2F) {
            q--;
        }
        while (q >= lim && s[q] >= 0x30 && s[q] <= 0x3F) {
            q--;
        }
        if (q >= 0 && s[q] == 0x9B) {
            return q;
        }
        if (q >= 1 && s[q] == '[' && s[q - 1] == 0x1B) {
            return q - 1;
        }
        return -1;
    }

    private static boolean isEnglishContractionAt(int[] s, int idx) {
        if (idx <= 0 || idx + 1 >= s.length || s[idx] != '\'' || !isAsciiAlpha(s[idx - 1])) {
            return false;
        }
        int wordStart = idx - 1;
        while (wordStart > 0 && isAsciiAlpha(s[wordStart - 1])) {
            wordStart--;
        }
        int wordLen = idx - wordStart;
        if (wordLen == 1 && (s[wordStart] == 'o' || s[wordStart] == 'O')) {
            if (wordStart == 0 || !isAsciiAlnum(s[wordStart - 1])) {
                if (idx + 5 < s.length && (idx + 6 >= s.length || !isAsciiAlnum(s[idx + 6]))) {
                    String tail = cpsToAsciiLower(s, idx + 1, idx + 6);
                    if ("clock".equals(tail)) {
                        return true;
                    }
                }
            }
        }
        if (wordLen == 1 && (s[wordStart] == 'I' || s[wordStart] == 'i')) {
            if (wordStart == 0 || !isAsciiAlnum(s[wordStart - 1])) {
                int c1 = s[idx + 1];
                if (idx + 2 >= s.length || !isAsciiAlnum(s[idx + 2])) {
                    return c1 == 'm' || c1 == 'd' || (s[wordStart] == 'I' && (c1 == 'M' || c1 == 'D'));
                }
                if (idx + 2 < s.length && (idx + 3 >= s.length || !isAsciiAlnum(s[idx + 3]))) {
                    int c2 = s[idx + 2];
                    return (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l')
                            || (s[wordStart] == 'I' && ((c1 == 'V' && c2 == 'E') || (c1 == 'L' && c2 == 'L')));
                }
            }
            return false;
        }
        if (wordLen < 2) {
            return false;
        }
        boolean prevAllUpper = true;
        for (int k = wordStart; k < idx; k++) {
            if (!isAsciiUpper(s[k])) {
                prevAllUpper = false;
                break;
            }
        }
        int c1 = s[idx + 1];
        if (idx + 2 >= s.length || !isAsciiAlnum(s[idx + 2])) {
            return switch (c1) {
                case 's', 't', 'm', 'd' -> true;
                case 'S', 'T', 'M', 'D' -> prevAllUpper;
                default -> false;
            };
        }
        if (idx + 2 < s.length && (idx + 3 >= s.length || !isAsciiAlnum(s[idx + 3]))) {
            int c2 = s[idx + 2];
            if ((c1 == 'r' && c2 == 'e') || (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l')) {
                return true;
            }
            return prevAllUpper
                    && ((c1 == 'R' && c2 == 'E') || (c1 == 'V' && c2 == 'E') || (c1 == 'L' && c2 == 'L'));
        }
        return false;
    }

    private static boolean isEnglishPluralPossessiveAt(int[] s, int idx) {
        return idx >= 2 && s[idx] == '\''
                && (s[idx - 1] == 's' || s[idx - 1] == 'S')
                && isAsciiAlpha(s[idx - 2])
                && (idx + 1 >= s.length || !isAsciiAlnum(s[idx + 1]));
    }

    private static boolean isRedactedPlaceholderToken(int[] tok, int len) {
        if (len > REDACTED_CPS.length + 1 || len > tok.length) {
            return false;
        }
        if (len == REDACTED_CPS.length && arraysEqualPrefix(tok, REDACTED_CPS, len)) {
            return true;
        }
        return len == REDACTED_CPS.length + 1
                && tok[len - 1] == '.'
                && arraysEqualPrefix(tok, REDACTED_CPS, REDACTED_CPS.length);
    }

    private static boolean isAuthProseWord(int[] tok, int len) {
        if (len == 0 || len > 16 || len > tok.length) {
            return false;
        }
        boolean allLower = true;
        boolean allUpper = true;
        boolean titleCase = isAsciiUpper(tok[0]);
        for (int i = 0; i < len; i++) {
            int c = tok[i];
            if (!isAsciiAlpha(c)) {
                return false;
            }
            if (isAsciiUpper(c)) {
                allLower = false;
                if (i > 0) {
                    titleCase = false;
                }
            } else {
                allUpper = false;
            }
        }
        if (!(allLower || allUpper || titleCase)) {
            return false;
        }
        return AUTH_PROSE_STOPWORDS.contains(cpsToAsciiLower(tok, 0, len));
    }

    private static boolean looksLikeBearerToken(int[] tok, int len, boolean hasNonLower) {
        if (len < 4 || isRedactedPlaceholderToken(tok, len) || isAuthProseWord(tok, len)) {
            return false;
        }
        return len >= 6 || hasNonLower;
    }

    private static boolean looksLikeBasicToken(
            int[] tok,
            int len,
            boolean hasUpper,
            boolean hasLower,
            boolean hasSpecial
    ) {
        if (len < 4 || isRedactedPlaceholderToken(tok, len) || isAuthProseWord(tok, len)) {
            return false;
        }
        return len >= 8 || (hasUpper && hasLower) || hasSpecial;
    }

    // -------------------------------------------------------------------------
    // Low-level character & escape utilities
    // -------------------------------------------------------------------------

    private static boolean isNonQuoteBackslashEscapeTarget(int[] cps, int idx) {
        if (idx >= cps.length) {
            return false;
        }
        int nxt = cps[idx];
        if (decodeSimpleJsonEscape(nxt) >= 0) {
            return true;
        }
        if ((nxt == 'x' || nxt == 'X') && isNHex(cps, idx + 1, 2)) {
            return true;
        }
        if (nxt == 'U' && isNHex(cps, idx + 1, 8)) {
            int cp8 = parseNHex(cps, idx + 1, 8);
            if (cp8 >= 0 && cp8 <= Character.MAX_CODE_POINT) {
                return true;
            }
        }
        if (nxt == 'u' || nxt == 'U') {
            if (isNHex(cps, idx + 1, 4)) {
                return true;
            }
            return findBracedUnicodeEnd(cps, idx + 1) > 0;
        }
        return false;
    }

    private static int decodeSimpleJsonEscape(int nxt) {
        return switch (nxt) {
            case '/' -> '/';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case 'b' -> '\b';
            case 'f' -> '\f';
            default -> -1;
        };
    }

    private static int findBracedUnicodeEnd(int[] cps, int braceIdx) {
        int n = cps.length;
        if (braceIdx >= n || cps[braceIdx] != '{') {
            return -1;
        }
        int p = braceIdx + 1;
        boolean sawZero = false;
        while (p < n && cps[p] == '0') {
            sawZero = true;
            p++;
        }
        int sigDigits = 0;
        while (p < n && sigDigits < 6 && isHexCp(cps[p])) {
            p++;
            sigDigits++;
        }
        if ((!sawZero && sigDigits == 0) || p >= n || cps[p] != '}') {
            return -1;
        }
        return p;
    }

    private static int parseBracedUnicodeValue(int[] cps, int braceIdx, int closeIdx) {
        int p = braceIdx + 1;
        while (p < closeIdx && cps[p] == '0') {
            p++;
        }
        int val = 0;
        for (int k = p; k < closeIdx; k++) {
            val = (val << 4) | hexVal(cps[k]);
        }
        return val <= Character.MAX_CODE_POINT ? val : -1;
    }

    private static boolean isValidPercent(int[] cps, int i) {
        return i + 2 < cps.length && cps[i] == '%' && isHexCp(cps[i + 1]) && isHexCp(cps[i + 2]);
    }

    private static boolean isNHex(int[] cps, int start, int count) {
        if (start + count > cps.length) {
            return false;
        }
        for (int k = start; k < start + count; k++) {
            if (!isHexCp(cps[k])) {
                return false;
            }
        }
        return true;
    }

    private static int parseNHex(int[] cps, int start, int count) {
        int val = 0;
        for (int k = start; k < start + count; k++) {
            val = (val << 4) | hexVal(cps[k]);
        }
        return val;
    }

    private static String decodeUtf8Replace(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            return "\uFFFD";
        }
    }

    private static boolean startsWithAsciiCi(String text, int offset, String targetLower) {
        int tLen = targetLower.length();
        if (offset < 0 || offset + tLen > text.length()) {
            return false;
        }
        for (int k = 0; k < tLen; k++) {
            char c = text.charAt(offset + k);
            if (c >= 'A' && c <= 'Z') {
                c = (char) (c + 32);
            }
            if (c != targetLower.charAt(k)) {
                return false;
            }
        }
        return true;
    }

    private static boolean startsWithCps(int[] cps, int offset, int[] target) {
        if (offset < 0 || offset + target.length > cps.length) {
            return false;
        }
        for (int k = 0; k < target.length; k++) {
            if (cps[offset + k] != target[k]) {
                return false;
            }
        }
        return true;
    }

    private static boolean arraysEqualPrefix(int[] a, int[] b, int len) {
        for (int i = 0; i < len; i++) {
            if (a[i] != b[i]) {
                return false;
            }
        }
        return true;
    }

    private static String cpsToAsciiLower(int[] cps, int start, int end) {
        StringBuilder sb = new StringBuilder(end - start);
        for (int i = start; i < end; i++) {
            int c = cps[i];
            if (c >= 'A' && c <= 'Z') {
                c += 32;
            }
            sb.appendCodePoint(c);
        }
        return sb.toString();
    }

    private static int classify7BitCsKind(int cp) {
        return switch (cp) {
            case ']' -> CS_OSC;
            case 'P' -> CS_DCS;
            case 'X' -> CS_SOS;
            case '^' -> CS_PM;
            case '_' -> CS_APC;
            default -> CS_NONE;
        };
    }

    private static int classifyC1CsKind(int cp) {
        return switch (cp) {
            case 0x9D -> CS_OSC;
            case 0x90 -> CS_DCS;
            case 0x98 -> CS_SOS;
            case 0x9E -> CS_PM;
            case 0x9F -> CS_APC;
            default -> CS_NONE;
        };
    }

    private static boolean is2ByteEcma48Esc(int cp) {
        if (cp < 0x30 || cp > 0x7E) {
            return false;
        }
        return cp != '[' && cp != ']' && cp != 'P' && cp != 'X' && cp != '^' && cp != '_';
    }

    private static boolean isRawC1SequenceByte(int b) {
        return b == 0x90 || b == 0x98 || b == 0x9B || b == 0x9C || b == 0x9D || b == 0x9E || b == 0x9F;
    }

    private static boolean isDisallowedControl(int cp) {
        return cp <= 0x1F || (cp >= 0x7F && cp <= 0x9F) || cp == 0x2028 || cp == 0x2029;
    }

    private static boolean isAsciiLower(int c) {
        return c >= 'a' && c <= 'z';
    }

    private static boolean isAsciiUpper(int c) {
        return c >= 'A' && c <= 'Z';
    }

    private static boolean isAsciiAlpha(int c) {
        return isAsciiLower(c) || isAsciiUpper(c);
    }

    private static boolean isAsciiDigit(int c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isAsciiAlnum(int c) {
        return isAsciiAlpha(c) || isAsciiDigit(c);
    }

    private static boolean isHexCp(int c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static int hexVal(int c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    private static boolean isCredentialDelimiter(int c) {
        return switch (c) {
            case '"', '\'', '`', '<', '>', ',', ';', '(', ')', '[', ']', '{', '}', '\\', '&' -> true;
            default -> false;
        };
    }

    private static boolean isCredentialBodyCp(int c) {
        return c > 0x20 && c < 0x7F && !isCredentialDelimiter(c);
    }

    private static boolean isAuthTokenCp(int c) {
        return c > 0x20 && c < 0x7F && !isCredentialDelimiter(c);
    }

    private static boolean isBasicTokenCp(int c) {
        return isAsciiAlnum(c) || c == '+' || c == '/' || c == '=' || c == ':' || c == '-' || c == '_';
    }

    private static boolean isBasicTrailingDelimiter(int c) {
        return switch (c) {
            case '@', '?', '!', '#', '$', '*', '~', '|', '^' -> true;
            default -> false;
        };
    }

    private static boolean isAuthSeparator(int c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0B || c == 0x0C || c == '+';
    }

    private static boolean isV1Whitespace(int c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0B || c == 0x0C;
    }

    private static boolean isChallengeValueBadStart(int c) {
        return switch (c) {
            case ' ', '\t', '\n', '\r', ',', ';', ':', '}', ']', ')', '"', '\'', '\\', '<', '>', '&' -> true;
            default -> false;
        };
    }

    private static boolean isChallengeAfterCloseOk(int c) {
        return switch (c) {
            case ' ', '\t', '\n', '\r', ',', ';', ')', ']', '}', '"', '\'', '<' -> true;
            default -> false;
        };
    }
}
