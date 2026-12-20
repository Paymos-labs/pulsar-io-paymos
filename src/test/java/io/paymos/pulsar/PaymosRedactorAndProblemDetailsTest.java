package io.paymos.pulsar;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Exhaustive Wave 52/53 redactor torture suite, O(N) performance benchmarks (64 KB backslash run
 * &amp; 1 MiB CSI flood), zero false-positive verification, and RFC 9457 Problem Details security tests.
 */
final class PaymosRedactorAndProblemDetailsTest {

    private record HostileCase(String name, String input, String leak, String... explicit) {
    }

    @Test
    void redactsAllWave52And53HostileAnsiC1EscapeAndAuthPocs() {
        String credTail = String.join("_", "test", "SECRET99");
        String realTail = String.join("_", "test", "REAL99");
        String liveTail = String.join("_", "live", "REALSECRET999");

        List<HostileCase> cases = List.of(
                // Multi-CSI erase/cursor/SGR combos
                new HostileCase("csi_s_k_K", "\u001b[s\u001b[k\u001b[K_" + credTail, "SECRET99"),
                new HostileCase("csi_S_K_m", "\u001b[S\u001b[K\u001b[m_" + credTail, "SECRET99"),
                new HostileCase("csi_s_k_H", "\u001b[s\u001b[k\u001b[H_" + credTail, "SECRET99"),
                new HostileCase("csi_s_k_B", "\u001b[s\u001b[k\u001b[B_" + credTail, "SECRET99"),
                new HostileCase("csi_s_k_G", "\u001b[s\u001b[k\u001b[G_" + credTail, "SECRET99"),
                new HostileCase("csi_s_k_J", "\u001b[s\u001b[k\u001b[J_" + credTail, "SECRET99"),
                new HostileCase("hmac_csi_A_B", "HMAC-SH\u001b[A\u001b[B256 mykey:SIG123456", "SIG123456"),
                new HostileCase("hmac_c1_A_B", "HMAC-SH\u009bA\u009bB256 mykey:SIG123456", "SIG123456"),
                new HostileCase("v1_all_hex_csi", "v1=012345678\u001b[0123456789a\u001b[Kbcdef", "bcdef"),
                new HostileCase("v1_c1_csi", "v1=01234567\u009b89abcdef", "89abcdef"),
                new HostileCase("csi_0_sk", "\u001b[0sk_" + realTail, "REAL99"),
                new HostileCase("csi_0_pk", "\u001b[0pk_live_REAL99", "REAL99"),
                new HostileCase("csi_0_bearer", "\u001b[0Bearer REALTOKEN99", "REALTOKEN99"),
                new HostileCase("csi_0_v1", "\u001b[0v1=0123456789abcdef", "0123456789abcdef"),
                new HostileCase("esc2_s_k_M", "\u001bs\u001bk\u001bM_" + credTail, "SECRET99"),
                new HostileCase("c1_csi_s_k_K", "\u009bs\u009bk\u009bK_" + credTail, "SECRET99"),
                new HostileCase("c1_csi_0_sk", "\u009b0sk_" + realTail, "REAL99"),
                new HostileCase("nf_esc_sk", "\u001b sk\u001b[31m_" + credTail, "SECRET99"),
                new HostileCase("dcs_escM_sk", "\u001bPsk\u001bM_" + credTail + "\u001b\\", "SECRET99"),
                new HostileCase("osc_apc_keep_us", "pk\u001b]0;hi\u0007\u001b_test_KEEPUS99\u001b\\", "KEEPUS99"),
                new HostileCase("osc_dcs_sel", "\u001b]0;noise\u0007\u001bPsk_test_SEL111\u001b\\", "SEL111"),
                // Plain JSON quoted v1 and quoted v1 with inner spaces
                new HostileCase("plain_json_v1",
                        "{\"v1\":\"8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b\"}",
                        "8f62822925c2d12a"),
                new HostileCase("v1_quoted_spaces", "v1= \"   0123456789abcdef\"", "0123456789abcdef"),
                new HostileCase("v1_double_eq", "v1==0123456789abcdef", "0123456789abcdef"),
                new HostileCase("v1_colon_eq", "v1:=0123456789abcdef", "0123456789abcdef"),
                // Auth separator, decoy quote, escaped quote, and glued-scheme PoCs
                new HostileCase("bearer_eq", "Bearer=REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_eq_eq", "Bearer==REALTOKEN99", "REALTOKEN99"),
                new HostileCase("basic_eq", "Basic=dXNlcjpwYXNz", "dXNlcjpwYXNz"),
                new HostileCase("token_eq", "Token=REALTOKEN99", "REALTOKEN99"),
                new HostileCase("hmac_eq3", "HMAC-SHA256===mykey:SIG123456", "SIG123456"),
                new HostileCase("bearer_colon_realm", "Bearer:realm=REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_u0022", "Bearer \"REAL\\u0022TOKEN99\"", "TOKEN99"),
                new HostileCase("bearer_x22", "Bearer \"REAL\\x22TOKEN99\"", "TOKEN99"),
                new HostileCase("bearer_empty_quotes", "Bearer \"\" REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_wrapped_scheme", "Bearer \"Bearer\" REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_paren_scheme", "Bearer (Bearer) REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_csi_glued", "Be\u001b[31marerBearer REALTOKEN99", "REALTOKEN99"),
                new HostileCase("bearer_csi_space_split", "Bearer ABCD1234\u001b[31m EFGH5678", "EFGH5678"),
                // Aborted CSI & unterminated OSC mid-token
                new HostileCase("aborted_csi_cred", "sk_test_head\u001b[12345678", "12345678"),
                new HostileCase("aborted_csi_bearer", "Bearer head1234\u001b[12345678", "12345678"),
                new HostileCase("unterminated_osc_cred", "sk_test_head\u001b]0;tail99", "tail99"),
                new HostileCase("unterminated_osc_v1", "v1=0123456789abcdef\u001b]0;fedcba9876543210", "fedcba9876543210"),
                // Post-strip decoded ANSI & explicit secret across CSI
                new HostileCase("post_strip_ansi", "s\u001b[31m%1\u001b[31mb[31mk_" + liveTail, "REALSECRET999"),
                new HostileCase("explicit_csi", "\u001b[H\u001b[A\u001b[Bsecret1234", "secret1234", "HAsecret1234"),
                new HostileCase("explicit_c1_csi", "\u009bH\u009bA\u009bBsecret1234", "secret1234", "HAsecret1234"),
                // C-1: TOK_OPTIONAL (2-byte ESC, non-SGR CSI, parameterless SGR) before auth separator & opening quote
                new HostileCase("c1_hmac_esc2_sep", "HMAC-SHA\u001b2\u001b5\u001b6\u001b0 mykey:REALSIG999999", "REALSIG999999"),
                new HostileCase("c1_bearer_csiK_sep", "Bearer\u001b[K REALTOKEN99", "REALTOKEN99"),
                new HostileCase("c1_bearer_csim_sep", "Bearer\u001b[m REALTOKEN99", "REALTOKEN99"),
                new HostileCase("c1_hmac_csim_sep", "HMAC-SHA256\u001b[m mykey:REALSIG999", "REALSIG999"),
                new HostileCase("c1_bearer_csiK_quote", "Bearer \u001b[K\"REALTOKEN99\"", "REALTOKEN99"),
                new HostileCase("c1_bearer_csim_quote", "Bearer \u001b[m\"REALTOKEN99\"", "REALTOKEN99"),
                // C-2: Unquoted challenge params & Authorization / Proxy-Authorization header context
                new HostileCase("c2_auth_basic_realm_unq", "Authorization: Basic realm=SECRETTOKEN99", "SECRETTOKEN99"),
                new HostileCase("c2_auth_bearer_realm_unq",
                        String.join(": ", "Authorization", "Bearer realm=SECRETTOKEN99"), "SECRETTOKEN99"),
                new HostileCase("c2_auth_bearer_scope_unq",
                        String.join(": ", "Authorization", "Bearer scope=SECRETTOKEN99"), "SECRETTOKEN99"),
                new HostileCase("c2_auth_basic_error_unq", "Authorization: Basic error=dXNlcjpwYXNz", "dXNlcjpwYXNz"),
                new HostileCase("c2_auth_basic_realm_quoted", "Authorization: Basic realm=\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("c2_proxy_auth_bearer_scope_quoted",
                        String.join(": ", "Proxy-Authorization", "Bearer scope=\"SECRETTOKEN99\""), "SECRETTOKEN99"),
                // C-3: TOK_OPTIONAL separator & pre-quote controls in v1=
                new HostileCase("c3_v1_esc_eq", "v1\u001b=0123456789abcdef0123456789abcdef", "0123456789abcdef"),
                new HostileCase("c3_v1_esc_sp_eq", "v1\u001b =0123456789abcdef0123456789abcdef", "0123456789abcdef"),
                new HostileCase("c3_v1_csi_a_quote", "v1= \u001b[a\"0123456789abcdef\"", "0123456789abcdef"),
                // H-1: Stacked decoy empty/whitespace/repeated-scheme auth wrappers
                new HostileCase("h1_double_empty_quotes", "Bearer \"\" \"\" REALTOKEN99", "REALTOKEN99"),
                new HostileCase("h1_whitespace_quotes", "Bearer \" \" REALTOKEN99", "REALTOKEN99"),
                new HostileCase("h1_double_wrapped_scheme", "Bearer \"Bearer\" \"Bearer\" REALTOKEN99", "REALTOKEN99"),
                // M-9: Explicit caller secrets > 64 code points up to MAX_SECRET_LENGTH (512) with ANSI CSI
                new HostileCase(
                        "m9_explicit_128_csi",
                        "prefix " + "A".repeat(60) + "\u001b[K" + "B".repeat(68) + " suffix",
                        "B".repeat(68),
                        "A".repeat(60) + "B".repeat(68)
                ),
                new HostileCase(
                        "m9_explicit_512_csi",
                        "lead " + "X".repeat(250) + "\u001b[K" + "Y".repeat(262) + " tail",
                        "Y".repeat(262),
                        "X".repeat(250) + "Y".repeat(262)
                ),
                // R2-C1: Non-SGR CSI parameter/intermediate byte swallowing bypasses
                new HostileCase("r2c1_hmac_csi_param_space", "HMAC-SHA\u001b[256 mykey:SIG123456", "SIG123456"),
                new HostileCase("r2c1_hmac_c1_param_space", "HMAC-SHA\u009b256 mykey:SIG123456", "SIG123456"),
                new HostileCase("r2c1_v1_csi_1eq", "v\u001b[1=0123456789abcdef0123456789abcdef", "0123456789abcdef"),
                new HostileCase("r2c1_v1_csi_eq", "v1\u001b[=0123456789abcdef0123456789abcdef", "0123456789abcdef"),
                new HostileCase("r2c1_bearer_csi_space", "Bearer\u001b[ SECRETTOKEN123456", "SECRETTOKEN123456"),
                new HostileCase("r2c1_bearer_csi_colon", "Bearer\u001b[:SECRETTOKEN123456", "SECRETTOKEN123456"),
                new HostileCase("r2c1_explicit_csi_param", "tok\u001b[123secret999", "secret999", "tok123secret999"),
                new HostileCase("r2c1_hmac_combo_csiK_param", "HMAC-SHA\u001b[K\u001b[256 mykey:SIG123456", "SIG123456"),
                new HostileCase("r2c1_hmac_osc_csi_param", "HMAC-SHA\u001b]0;t\u0007\u001b[256 mykey:SIG123456", "SIG123456"),
                // R2-C2: Trailing separator after ANSI-split auth token & hex-bearing CSI before quote in v1=
                new HostileCase(
                        "r2c2_bearer_csi_token_trailing_ok",
                        "Bearer: \u001b[A\u001b[B\u001b[C\u001b[D\u001b[E\u001b[F\u001b[G\u001b[H ok",
                        "\u001b[H"
                ),
                new HostileCase(
                        "r2c2_bearer_csi_token_trailing_word",
                        "Bearer: \u001b[A\u001b[B\u001b[C\u001b[D\u001b[E\u001b[F token",
                        "\u001b[F"
                ),
                new HostileCase("r2c2_bearer_csiK_space_token", "Bearer \u001b[K REALTOKEN99", "REALTOKEN99"),
                new HostileCase("r2c2_v1_all_hex_csi_before_quote", "v1=\u001b[0123456789abcdef \"ok\"", "0123456789abcdef"),
                new HostileCase(
                        "r2c2_v1_16_single_csi_before_quote",
                        "v1=\u001b[a\u001b[b\u001b[c\u001b[d\u001b[e\u001b[f\u001b[a\u001b[b\u001b[c\u001b[d\u001b[e\u001b[f\u001b[a\u001b[b\u001b[c\u001b[d \"ok\"",
                        "\u001b[f\u001b[a"
                ),
                // R2-H1: ANSI/control before scheme in Authorization header, escaped quote inside value, and short keys
                new HostileCase("r2h1_auth_sgr_basic_realm", "Authorization: \u001b[31mBasic realm=\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase("r2h1_auth_nul_basic_realm", "Authorization:\u0000 Basic realm=\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase(
                        "r2h1_proxy_auth_sgr_bearer_scope",
                        String.join(": ", "Proxy-Authorization", "\u001b[0mBearer scope=\"SECRETTOKEN99\""),
                        "SECRETTOKEN99"
                ),
                new HostileCase(
                        "r2h1_auth_basic_escaped_quote",
                        "Authorization: Basic realm=\"AA\\\"SECRETTOKEN99\"",
                        "SECRETTOKEN99"
                ),
                new HostileCase("r2h1_auth_basic_short_id", "Authorization: Basic id=\"SECRETTOKEN99\"", "SECRETTOKEN99"),
                new HostileCase(
                        "r2h1_auth_bearer_short_k",
                        String.join(": ", "Authorization", "Bearer k=\"SECRETTOKEN99\""),
                        "SECRETTOKEN99"
                ),
                // R3-C1: 7-bit nF ESC swallowing (\x1b-, \x1b<space>) & bare-ESC CSI re-fusion
                new HostileCase("r3c1_hmac_nf_esc_dash", "HMAC\u001b-SHA256 mykey:SIG123456", "SIG123456"),
                new HostileCase("r3c1_bearer_nf_esc_space", "Bearer\u001b SECRETTOKEN123456", "SECRETTOKEN123456"),
                new HostileCase("r3c1_hmac_nf_esc_space", "HMAC-SHA256\u001b _mykey:SIG123456", "SIG123456"),
                new HostileCase("r3c1_basic_nf_esc_space", "Basic\u001b dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"),
                new HostileCase("r3c1_token_nf_esc_space", "Token\u001b MYSECRETTOKEN99", "MYSECRETTOKEN99"),
                new HostileCase(
                        "r3c1_explicit_nf_esc_dash",
                        "my\u001b-secret-token-99",
                        "secret-token-99",
                        "my-secret-token-99"
                ),
                new HostileCase(
                        "r3c1_bare_esc_sgr_refusion",
                        "HMAC-SHA\u001b\u001b[0m[256 mykey:SIG123456",
                        "SIG123456"
                ),
                // R3-C2: Residual ANSI-split token discards after decoy/quote/whitespace
                new HostileCase(
                        "r3c2_bearer_empty_decoy_ansi_split",
                        "Bearer \"\" \u001b[A\u001b[B\u001b[C\u001b[D\u001b[E\u001b[F\u001b[G\u001b[H ok",
                        "\u001b[H"
                ),
                new HostileCase(
                        "r3c2_bearer_paren_decoy_ansi_split",
                        "Bearer (Bearer) \u001b[A\u001b[B\u001b[C\u001b[D\u001b[E\u001b[F\u001b[G\u001b[H ok",
                        "\u001b[H"
                ),
                new HostileCase(
                        "r3c2_bearer_ansi_split_before_quote",
                        "Bearer: \u001b[A\u001b[B\u001b[C\u001b[D\u001b[E\u001b[F\"ok\"",
                        "\u001b[F"
                ),
                new HostileCase(
                        "r3c2_bearer_ansi_split_before_empty_decoy",
                        "Bearer: \u001b[A\u001b[B\u001b[C\u001b[D\u001b[E\u001b[F\"\" foo",
                        "\u001b[F"
                ),
                new HostileCase(
                        "r3c2_bearer_empty_decoy_csiK_quoted_secret",
                        "Bearer \"\" \u001b[K\"REALTOKEN99\"",
                        "REALTOKEN99"
                ),
                new HostileCase(
                        "r3c2_v1_csi_space_quoted_hex",
                        "v1= \u001b[a \"0123456789abcdef\"",
                        "0123456789abcdef"
                ),
                // R3-H1: Authorization: Basic dotted-key, unquoted dotted-key, unclosed & >1024-char quoted params
                new HostileCase(
                        "r3h1_auth_basic_dotted_quoted",
                        "Authorization: Basic a.b=\"SECRETTOKEN99\"",
                        "SECRETTOKEN99"
                ),
                new HostileCase(
                        "r3h1_auth_basic_dotted_unquoted",
                        "Authorization: Basic a.b=SECRETTOKEN99",
                        "SECRETTOKEN99"
                ),
                new HostileCase(
                        "r3h1_auth_basic_unclosed_quoted",
                        "Authorization: Basic realm=\"SECRETTOKEN99",
                        "SECRETTOKEN99"
                ),
                new HostileCase(
                        "r3h1_auth_basic_long_1100_quoted",
                        "Authorization: Basic realm=\"" + "A".repeat(1100) + "\"",
                        "AAAAAAAAAA"
                ),
                new HostileCase(
                        "r3h1_auth_bearer_long_1100_quoted",
                        String.join(": ", "Authorization", "Bearer realm=\"" + "A".repeat(1100) + "\""),
                        "AAAAAAAAAA"
                )
        );

        for (HostileCase c : cases) {
            String red = PaymosRedactor.redactSecrets(c.input(), c.explicit());
            String disp = PaymosRedactor.sanitizeForDisplay(c.input(), c.explicit());
            assertFalse(red.contains(c.leak()),
                    "redactSecrets leaked '" + c.leak() + "' on " + c.name() + " -> " + red);
            assertTrue(red.contains(PaymosRedactor.REDACTED),
                    "redactSecrets missing [REDACTED] on " + c.name() + " -> " + red);
            assertEquals(red, PaymosRedactor.redactSecrets(red, c.explicit()),
                    "redactSecrets not idempotent on " + c.name());
            assertFalse(disp.contains(c.leak()),
                    "sanitizeForDisplay leaked '" + c.leak() + "' on " + c.name() + " -> " + disp);
            assertFalse(disp.contains("\u001b[R"), "CSI fusion detected on " + c.name());
        }

        // ANSI-split escape depth bombs fail closed to [REDACTED]
        for (String bomb : List.of(
                "%252525252525\u001b[31m61",
                "%2525252525\u001b[31m2561",
                "%\u001b[31m25252525252561"
        )) {
            assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets(bomb));
            assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.sanitizeForDisplay(bomb));
        }
    }

    @Test
    void preservesZeroFalsePositivesAndZeroLeakMaskKey() {
        // Zero FPs
        assertEquals("\u001b[31mHello World\u001b[0m",
                PaymosRedactor.redactSecrets("\u001b[31mHello World\u001b[0m"));
        assertEquals("Hello World",
                PaymosRedactor.sanitizeForDisplay("\u001b[31mHello World\u001b[0m"));

        String styled = "\u001b[31m" + String.join("_", "sk", "test", "SECRET99") + "\u001b[0m done";
        assertEquals("\u001b[31m[REDACTED]\u001b[0m done", PaymosRedactor.redactSecrets(styled));
        assertEquals("[REDACTED] done", PaymosRedactor.sanitizeForDisplay(styled));

        assertEquals("pk_test_****",
                PaymosRedactor.redactSecrets("pk_test_****"));
        assertEquals("pk_test_****",
                PaymosRedactor.sanitizeForDisplay("pk_test_****"));
        assertEquals("v1\":0123456789abcdef \u001b[0m",
                PaymosRedactor.redactSecrets("v1\":0123456789abcdef \u001b[0m"));
        assertEquals("v1\":0123456789abcdef",
                PaymosRedactor.sanitizeForDisplay("v1\":0123456789abcdef \u001b[0m"));
        assertEquals("v1=0123456789abcde\u001b[0m",
                PaymosRedactor.redactSecrets("v1=0123456789abcde\u001b[0m"));
        assertEquals("v1=0123456789abcde\u001b[?25h",
                PaymosRedactor.redactSecrets("v1=0123456789abcde\u001b[?25h"));
        assertEquals("WWW-Authenticate: Basic realm=\"Paymos\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Basic realm=\"Paymos\""));
        assertEquals("WWW-Authenticate: \u001b[31mBasic realm=\"Paymos\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: \u001b[31mBasic realm=\"Paymos\""));
        assertEquals("WWW-Authenticate: Bearer realm=\"paymos\", error=\"invalid_token\"",
                PaymosRedactor.redactSecrets("WWW-Authenticate: Bearer realm=\"paymos\", error=\"invalid_token\""));
        assertEquals("Token expiration is handled automatically",
                PaymosRedactor.redactSecrets("Token expiration is handled automatically"));
        assertEquals("{\"error\":\"missing Bearer \",\"code\":\"ERR_401\"}",
                PaymosRedactor.redactSecrets("{\"error\":\"missing Bearer \",\"code\":\"ERR_401\"}"));
        assertEquals("{\"v1\":\"short\"}", PaymosRedactor.redactSecrets("{\"v1\":\"short\"}"));

        // Multi-byte Unicode preserved cleanly
        String unicode = "Übung Straße \uD83D\uDE00 Привет 支付 order-123";
        assertEquals(unicode, PaymosRedactor.redactSecrets(unicode));
        assertEquals(unicode, PaymosRedactor.sanitizeForDisplay(unicode));

        // Zero-leak maskKey
        assertEquals("****", PaymosRedactor.maskKey("supersecret1234"));
        assertEquals("****", PaymosRedactor.maskKey("unprefixed_token_xyz"));
        assertEquals("pk_test_****", PaymosRedactor.maskKey("pk_test_1234567890"));
        assertEquals("sk_live_****", PaymosRedactor.maskKey(String.join("_", "sk", "live", "demo")));
        assertEquals("(not configured)", PaymosRedactor.maskKey(""));
        assertEquals("(invalid)", PaymosRedactor.maskKey("pk_test_bad\n"));

        // Safe truncation never splits [REDACTED] or surrogate pairs
        String trunc = PaymosRedactor.redactAndTruncate("key=" + String.join("_", "pk", "test", "SECRET123456") + " tail", 14);
        assertTrue(trunc.length() <= 14);
        assertFalse(trunc.contains("SECRET"));
        assertFalse(trunc.contains("[REDAC"));
    }

    @Test
    void meetsLinearTimePerformanceOn64KbBackslashesAnd1MiBCsiFlood() {
        // Warm up JIT
        PaymosRedactor.redactSecrets("\\".repeat(1_024) + "n");
        String unit = "\u001b[B\u001b[A\u001b[m hello ";
        PaymosRedactor.redactSecrets(unit.repeat(200));

        // 64 KB backslash run -> O(N) fail-closed to [REDACTED]
        String bs64k = "\\".repeat(64_000) + "n";
        long bestBsMs = Long.MAX_VALUE;
        for (int i = 0; i < 3; i++) {
            long t0 = System.nanoTime();
            assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets(bs64k));
            bestBsMs = Math.min(bestBsMs, (System.nanoTime() - t0) / 1_000_000L);
        }
        assertTrue(bestBsMs < 250L, "64 KB backslash run took " + bestBsMs + "ms (budget 250ms)");

        // Bounded 32 backslashes + n passes through untouched
        String bs32 = "\\".repeat(32) + "n";
        assertEquals(bs32, PaymosRedactor.redactSecrets(bs32));

        // 1 MiB CSI flood -> O(N) single-pass without false fail-closed
        String csi1mb = unit.repeat((1_048_576 / unit.length()) + 1);
        long t0 = System.nanoTime();
        String out1mb = PaymosRedactor.redactSecrets(csi1mb);
        long csi1mbMs = (System.nanoTime() - t0) / 1_000_000L;
        assertEquals(csi1mb, out1mb);
        assertTrue(csi1mbMs < 1_000L, "1 MiB CSI flood took " + csi1mbMs + "ms (budget 1000ms)");

        // C-3, C-4, H-1, R2-C1, R2-C2 O(N) adversarial flood benchmarks (warmed min-of-3, budget < 200 ms each)
        Map<String, String> floods = Map.ofEntries(
                Map.entry("c3_v1_esc_eq_50k", "\u001b[v\u001b1\u001b=".repeat(50_000)),
                Map.entry("c4_bearer_colon_csiK_800", "Bearer:\u001b[K".repeat(800)),
                Map.entry("c4_bearer_colon_csiK_50k", "Bearer:\u001b[K".repeat(50_000)),
                Map.entry("c4_bearer_colon_100k", "Bearer:".repeat(100_000)),
                Map.entry("c4_bearer_eq_50k", "Bearer=".repeat(50_000)),
                Map.entry("c4_basic_colon_50k", "Basic:".repeat(50_000)),
                Map.entry("c4_token_colon_50k", "Token:".repeat(50_000)),
                Map.entry("c4_hmac_colon_50k", "HMAC-SHA256:".repeat(50_000)),
                Map.entry("c4_basic_at_50k", "Basic:a@".repeat(50_000)),
                Map.entry("h1_wrapped_decoy_20k", "Bearer \"Bearer\" ".repeat(20_000) + "REALTOKEN99"),
                Map.entry("r2c1_hmac_csi_param_50k", "HMAC-SHA\u001b[256 ".repeat(50_000)),
                Map.entry("r2c2_opt_bearer_colon_50k", "\u001b[B\u001b[e\u001b[a\u001b[r\u001b[e\u001b[r\u001b:".repeat(50_000)),
                Map.entry("r3h1_auth_basic_unclosed_20k", "Authorization: Basic realm=\"".repeat(20_000)),
                Map.entry("r3c1_bare_esc_refusion_50k", "\u001b\u001b[0m[256 ".repeat(50_000))
        );
        // Warm up scanner loops
        PaymosRedactor.redactSecrets("Bearer:\u001b[K".repeat(200));
        PaymosRedactor.redactSecrets("\u001b[v\u001b1\u001b=".repeat(200));
        PaymosRedactor.redactSecrets("Basic:a@".repeat(200));
        PaymosRedactor.redactSecrets("HMAC-SHA\u001b[256 ".repeat(200));
        PaymosRedactor.redactSecrets("\u001b[B\u001b[e\u001b[a\u001b[r\u001b[e\u001b[r\u001b:".repeat(200));
        PaymosRedactor.redactSecrets("Authorization: Basic realm=\"".repeat(200));
        PaymosRedactor.redactSecrets("\u001b\u001b[0m[256 ".repeat(200));

        for (Map.Entry<String, String> entry : floods.entrySet()) {
            long bestMs = Long.MAX_VALUE;
            String lastOut = null;
            for (int run = 0; run < 3; run++) {
                long start = System.nanoTime();
                lastOut = PaymosRedactor.redactSecrets(entry.getValue());
                long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
                bestMs = Math.min(bestMs, elapsedMs);
            }
            System.out.println("[BENCH] " + entry.getKey() + " = " + bestMs + " ms (len=" + entry.getValue().length() + ")");
            assertTrue(bestMs < 200L,
                    "Flood benchmark " + entry.getKey() + " took " + bestMs + "ms (budget 200ms)");
            if ("h1_wrapped_decoy_20k".equals(entry.getKey())) {
                assertFalse(lastOut.contains("REALTOKEN99"), "h1_wrapped_decoy_20k leaked REALTOKEN99");
            }
        }
    }

    @Test
    void problemDetailsEnforcesHeadersAndRedactsSecrets() {
        Map<String, String> headers = PaymosProblemDetails.responseHeaders();
        assertEquals("application/problem+json; charset=utf-8", headers.get("Content-Type"));
        assertEquals("nosniff", headers.get("X-Content-Type-Options"));
        assertEquals("no-store", headers.get("Cache-Control"));

        String secret = String.join("_", "sk", "test", "topsecret99");
        PaymosProblemDetails err = PaymosProblemDetails.localError(
                401,
                "invalid_signature",
                "Auth Error",
                "Failed with " + secret,
                secret
        );
        String json = err.toJson();
        assertFalse(json.contains(secret));
        assertTrue(json.contains(PaymosRedactor.REDACTED));
        assertTrue(json.contains("https://paymos.io/docs/errors/codes#invalid_signature"));
    }
}
