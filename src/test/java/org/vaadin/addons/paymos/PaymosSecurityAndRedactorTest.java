package org.vaadin.addons.paymos;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * Hostile security tests for credential pairing, O(N) fail-closed redaction, safe truncation,
 * and RFC 9457 Problem Details handling.
 */
final class PaymosSecurityAndRedactorTest {

    @Test
    void realPaymosCredentialPairingAllowsBothPkAndRkWithMatchingSkSecret() {
        PaymosRedactor.KeyMetadata pkLive = PaymosRedactor.validateCredentialPair("pk_live_demo1", "sk_live_demo1");
        assertEquals(PaymosRedactor.KeyRole.PAYMENT, pkLive.role());
        assertEquals(PaymosRedactor.KeyEnvironment.LIVE, pkLive.environment());
        assertEquals("pk_live_****", pkLive.maskedKey());

        PaymosRedactor.KeyMetadata rkLive = PaymosRedactor.validateCredentialPair("rk_live_demo1", "sk_live_demo1");
        assertEquals(PaymosRedactor.KeyRole.PAYOUT, rkLive.role());
        assertEquals(PaymosRedactor.KeyEnvironment.LIVE, rkLive.environment());
        assertEquals("rk_live_****", rkLive.maskedKey());

        PaymosRedactor.KeyMetadata pkTest = PaymosRedactor.validateCredentialPair("pk_test_demo1", "sk_test_demo1");
        assertEquals(PaymosRedactor.KeyRole.PAYMENT, pkTest.role());
        assertEquals(PaymosRedactor.KeyEnvironment.SANDBOX, pkTest.environment());

        PaymosRedactor.KeyMetadata rkTest = PaymosRedactor.validateCredentialPair("rk_test_demo1", "sk_test_demo1");
        assertEquals(PaymosRedactor.KeyRole.PAYOUT, rkTest.role());
        assertEquals(PaymosRedactor.KeyEnvironment.SANDBOX, rkTest.environment());

        // Signer accepts rk_live_* + sk_live_* directly without requiring fabricated prefixes
        assertDoesNotThrow(() -> PaymosSigner.signRequest(
                "rk_live_demo1", "sk_live_demo1", "GET", "/v1/balances", Map.of(), "", 1700000000L));
    }

    @Test
    void mismatchedEnvironmentsUppercaseAndInvalidCredentialPrefixesAreRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("pk_live_demo1", "sk_test_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("rk_test_demo1", "sk_live_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("PK_LIVE_demo1", "sk_live_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("pk_live_demo1", "SK_LIVE_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("rk_live_demo1", "rs_live_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("wgt_demo1", "sk_live_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("pk_test_demo1", "plain_secret"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.signRequest("pk_live_demo1", "sk_test_demo1", "GET", "/v1/invoices", Map.of(), "", 1700000000L));
    }

    @Test
    void signerRejectsActiveSecretOrCredentialsInPathOrQuery() {
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_demo1", "sk_test_sec99", "GET", "/v1/invoices/sk_test_sec99", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_demo1", "sk_test_sec99", "GET", "/v1/invoices", Map.of("q", "sk_test_sec99"), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_demo1", "sk_test_sec99", "GET", "/v1/invoices", Map.of("q", "%73k_test_sec99"), "", 1700000000L));

        PaymosSigner.SignedRequest req = PaymosSigner.signRequest(
                "pk_test_demo1", "sk_test_sec99", "GET", "/v1/invoices", Map.of(), "", 1700000000L);
        String logged = req.toString();
        assertFalse(logged.contains("sk_test_sec99"));
        assertFalse(logged.contains(req.signature()));
        assertTrue(logged.contains("[REDACTED]"));
    }

    @Test
    void redactorScrubsRawMultiPassPercentAndJsonUnicodeEscapedSecrets() {
        // Raw secrets + HMAC + v1
        String raw = "Failed auth HMAC-SHA256 pk_test_abc:dGVzdHNpZw== with sk_test_mysec1 and whsec_myhook1 and v1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String redactedRaw = PaymosRedactor.redactSecrets(raw);
        assertFalse(redactedRaw.contains("pk_test_abc"));
        assertFalse(redactedRaw.contains("dGVzdHNpZw=="));
        assertFalse(redactedRaw.contains("sk_test_mysec1"));
        assertFalse(redactedRaw.contains("whsec_myhook1"));
        assertFalse(redactedRaw.contains("0123456789abcdef"));
        assertTrue(redactedRaw.contains("HMAC-SHA256 [REDACTED]"));

        // Benign percentages and masked placeholders remain intact
        assertEquals("Fee 1.0% with key pk_test_****.", PaymosRedactor.redactSecrets("Fee 1.0% with key pk_test_****."));

        // Single percent-encoded secret
        String pct1 = "Token=%73%6b%5f%74%65%73%74%5fsec123 ok";
        String redPct1 = PaymosRedactor.redactSecrets(pct1);
        assertFalse(redPct1.contains("%73"));
        assertFalse(redPct1.contains("sec123"));
        assertEquals("Token=[REDACTED] ok", redPct1);

        // Multi-pass percent-encoded secret (3 passes)
        String pct3 = "Leak %252573k_test_sec999 end";
        String redPct3 = PaymosRedactor.redactSecrets(pct3);
        assertFalse(redPct3.contains("sec999"));
        assertEquals("Leak [REDACTED] end", redPct3);

        // JSON Unicode-escaped secret (single and double backslash)
        String jsonEsc = "{\"msg\":\"bad \\u0073k\\u005ftest\\u005fsec456\"}";
        String redJsonEsc = PaymosRedactor.redactSecrets(jsonEsc);
        assertFalse(redJsonEsc.contains("sec456"));
        assertFalse(redJsonEsc.contains("\\u0073"));
        assertTrue(redJsonEsc.contains("[REDACTED]"));

        String doubleJsonEsc = "bad \\\\u0073k_test_sec789 ok";
        String redDoubleJson = PaymosRedactor.redactSecrets(doubleJsonEsc);
        assertFalse(redDoubleJson.contains("sec789"));
        assertTrue(redDoubleJson.contains("[REDACTED]"));

        // Mixed JSON hex escape + percent-encoding
        String mixed = "mixed \\u002573k_test_sec321 ok";
        String redMixed = PaymosRedactor.redactSecrets(mixed);
        assertFalse(redMixed.contains("sec321"));
        assertTrue(redMixed.contains("[REDACTED]"));

        // Deeply nested escape evasion (> 6 passes) fails closed
        String deep = "evasion %2525252525252573k_test_sec000";
        assertEquals(PaymosRedactor.REDACTED, PaymosRedactor.redactSecrets(deep));

        // Explicit custom secret encoded via JSON Unicode escape or percent-encoding
        String custom = "CustomSecretValue99";
        String customEncoded = "Header \\u0043ustomSecretValue99 and %43ustomSecretValue99";
        String redCustom = PaymosRedactor.redactSecrets(customEncoded, custom);
        assertFalse(redCustom.contains("ustomSecretValue99"));
        assertEquals("Header [REDACTED] and [REDACTED]", redCustom);
    }

    @Test
    void redactAndTruncateNeverSplitsRedactedTokenOrSurrogatePairs() {
        String input = "Err sk_test_secret123 tail message";
        for (int max = 1; max <= 35; max++) {
            String out = PaymosRedactor.redactAndTruncate(input, max);
            assertTrue(out.length() <= max, "Output exceeded max=" + max + ": " + out);
            assertFalse(PaymosRedactor.containsUnpairedSurrogate(out));
            // Must never contain a partial prefix of "[REDACTED]"
            String stripped = out.replace("[REDACTED]", "");
            assertFalse(stripped.contains("[R"), "Split [REDACTED] at max=" + max + ": " + out);
            assertFalse(stripped.contains("REDACTED"), "Split [REDACTED] at max=" + max + ": " + out);
        }

        // Surrogate pair emoji at truncation boundary must never split
        String emojiInput = "Hi \uD83D\uDE00\uD83D\uDE00\uD83D\uDE00 world";
        for (int max = 1; max <= emojiInput.length() + 2; max++) {
            String out = PaymosRedactor.redactAndTruncate(emojiInput, max);
            assertTrue(out.length() <= max);
            assertFalse(PaymosRedactor.containsUnpairedSurrogate(out), "Unpaired surrogate at max=" + max);
        }

        // ANSI and control characters scrubbed
        String ansi = "\u001B[31mAlert\u001B[0m\r\nline2\u2028line3";
        assertEquals("Alert  line2 line3", PaymosRedactor.redactAndTruncate(ansi, 64));
    }

    @Test
    void redactorRunsInLinearTimeOnLargeAdversarialInput() {
        StringBuilder hostile = new StringBuilder(120_000);
        for (int i = 0; i < 4000; i++) {
            hostile.append("HMAC-SHA256 pk_test_a").append(i).append(":sig").append(i)
                    .append(" v1=0123456789abcdef0123 ");
        }
        long startNanos = System.nanoTime();
        String result = PaymosRedactor.redactSecrets(hostile.toString());
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        assertFalse(result.contains("pk_test_a"));
        assertTrue(elapsedMs < 2000L, "Expected linear-time redaction, took " + elapsedMs + "ms");
    }

    @Test
    void problemDetailsEnforcesHeadersAndNeverPromotesErrorsZero() {
        Map<String, String> headers = PaymosProblemDetails.responseHeaders();
        assertEquals("application/problem+json; charset=utf-8", headers.get("Content-Type"));
        assertEquals("nosniff", headers.get("X-Content-Type-Options"));
        assertEquals("no-store", headers.get("Cache-Control"));

        // Even when detail is omitted, the first field validation error must never replace top-level detail, code, or field
        String jsonNoDetail = """
                {
                  "type": "about:blank",
                  "title": "Bad Request",
                  "status": 400,
                  "code": "validation_failed",
                  "errors": [
                    {"code": "field_required", "field": "currency", "message": "Currency is required."},
                    {"code": "invalid_amount", "field": "amount", "message": "Amount must be positive."}
                  ]
                }
                """;
        Optional<PaymosProblemDetails> parsedOpt = PaymosProblemDetails.parseStrict(jsonNoDetail, 400);
        assertTrue(parsedOpt.isPresent());
        PaymosProblemDetails pd = parsedOpt.get();
        assertEquals("Bad Request", pd.detail());
        assertEquals("validation_failed", pd.code());
        assertNull(pd.field());
        assertEquals(2, pd.errors().size());
        assertFalse(pd.toSafeSummary().contains("Currency is required."));
        assertTrue(pd.toSafeSummary().contains("(2 field errors)"));

        // Raw HTML error response with secret never leaks HTML or secret
        PaymosProblemDetails fallback = PaymosProblemDetails.parseOrFallback(
                502, "<html><body>Bad Gateway sk_test_secret999</body></html>");
        assertEquals(502, fallback.status());
        assertFalse(fallback.detail().contains("<html>"));
        assertFalse(fallback.detail().contains("sk_test_secret999"));
        assertEquals("https://paymos.io/docs/errors/codes#bad_gateway", fallback.type());
    }

    @Test
    void signerEnforcesRouteBasedKeyRolesAndSandboxEnvironment() {
        // 1. Reject anonymous /v1/time (raw and percent-encoded)
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_demo1", "sk_test_demo1", "GET", "/v1/time", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "pk_live_demo1", "sk_live_demo1", "1700000000", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "pk_test_demo1", "sk_test_demo1", "1700000000", "GET", "/v1/%74ime", "", ""));

        // 2. Require Payout key (rk_*) on /v1/balances, /v1/withdrawals, and /v1/sandbox/withdrawals/...
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_live_demo1", "sk_live_demo1", "GET", "/v1/balances", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "pk_test_demo1", "sk_test_demo1", "1700000000", "POST", "/v1/withdrawals", "", "{}"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_demo1", "sk_test_demo1", "GET", "/v1/withdrawals/wdr_1", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", Map.of(), "", 1700000000L));
        assertDoesNotThrow(() -> PaymosSigner.signRequest(
                "rk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", Map.of(), "", 1700000000L));

        // 3. Require Payment key (pk_*) on invoices, payment-channels, payment-channel-deposits, refunds, and their sandbox routes
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_live_demo1", "sk_live_demo1", "POST", "/v1/invoices", Map.of(), "{}", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "rk_test_demo1", "sk_test_demo1", "1700000000", "GET", "/v1/invoices/inv_1", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_live_demo1", "sk_live_demo1", "GET", "/v1/payment-channels", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_live_demo1", "sk_live_demo1", "GET", "/v1/payment-channel-deposits/pcd_1", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_demo1", "sk_test_demo1", "POST", "/v1/refunds", Map.of(), "{}", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/payment-channels/pch_1/simulate-deposit", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/refunds/wdr_1/simulate", Map.of(), "", 1700000000L));
        assertDoesNotThrow(() -> PaymosSigner.signRequest(
                "pk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", Map.of(), "", 1700000000L));

        // 4. Require Sandbox (*_test_*) environment on any /v1/sandbox/... route
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_live_demo1", "sk_live_demo1", "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "rk_live_demo1", "sk_live_demo1", "1700000000", "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "", ""));
    }

    @Test
    void signerRejectsNonCanonicalPreFormattedQueryStrings() {
        // Unsorted keys
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign(
                "1700000000", "GET", "/v1/invoices", "?b=1&a=2", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "pk_test_demo1", "sk_test_demo1", "1700000000", "GET", "/v1/invoices", "?b=1&a=2", ""));

        // Unsorted repeated values
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign(
                "1700000000", "GET", "/v1/invoices", "?status=paid_over&status=paid", ""));

        // Lowercase percent-encoding instead of uppercase RFC 3986
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign(
                "1700000000", "GET", "/v1/invoices", "?project_id=prj%2fa", ""));

        // Canonical sorted query succeeds
        assertDoesNotThrow(() -> PaymosSigner.authorizationHeader(
                "pk_test_demo1", "sk_test_demo1", "1700000000", "GET", "/v1/invoices", "?a=2&b=1", ""));
    }

    @Test
    void redactorHandlesBracedUnicodeControlEscapesHmacSeparatorsAndSymbolSecrets() {
        // H2: Braced Unicode escapes (single and double-escaped, uppercase/lowercase, supplementary, invalid)
        String bracedLower = "err \\u{73}k_test_sec12 ok";
        assertEquals("err [REDACTED] ok", PaymosRedactor.redactSecrets(bracedLower));

        String bracedUpper = "err \\U{73}k\\u{5f}test\\u{5F}sec34 ok";
        assertEquals("err [REDACTED] ok", PaymosRedactor.redactSecrets(bracedUpper));

        String bracedDouble = "err \\\\u{73}k_test_sec56 ok";
        assertEquals("err [REDACTED] ok", PaymosRedactor.redactSecrets(bracedDouble));

        // Benign braced supplementary/out-of-range escapes without secrets do not crash or false-positive
        assertEquals("icon \\u{1F600} bad \\u{D800} big \\u{110000}",
                PaymosRedactor.redactSecrets("icon \\u{1F600} bad \\u{D800} big \\u{110000}"));

        // H3: Literal JSON single-char control escapes (\n, \r, \t, \b, \f and double-escaped)
        assertEquals("a\\n[REDACTED]", PaymosRedactor.redactSecrets("a\\nsk_live_abc12"));
        assertEquals("a\\t[REDACTED]", PaymosRedactor.redactSecrets("a\\tsk_test_abc12"));
        assertEquals("a\\r[REDACTED]", PaymosRedactor.redactSecrets("a\\rwhsec_abc12"));
        assertEquals("a\\\\n[REDACTED]", PaymosRedactor.redactSecrets("a\\\\nsk_test_abc12"));
        String jsonV1 = "x\\nv1=0123456789abcdef0123456789abcdef";
        assertEquals("x\\nv1=[REDACTED]", PaymosRedactor.redactSecrets(jsonV1));
        assertEquals("x\\nHMAC-SHA256 [REDACTED]",
                PaymosRedactor.redactSecrets("x\\nHMAC-SHA256 pk_test_k:c2ln"));
        assertEquals("HMAC-SHA256\\t[REDACTED]",
                PaymosRedactor.redactSecrets("HMAC-SHA256\\tpk_test_k:c2ln"));
        assertEquals("line1\\nline2", PaymosRedactor.redactSecrets("line1\\nline2"));

        // H4: Alternate HMAC separators (%09, +, %2B, %0A, literal \n) and multiline v1=
        assertEquals("HMAC-SHA256%09[REDACTED]",
                PaymosRedactor.redactSecrets("HMAC-SHA256%09pk_test_k:c2ln"));
        assertEquals("HMAC-SHA256+[REDACTED]",
                PaymosRedactor.redactSecrets("HMAC-SHA256+pk_test_k:c2ln"));
        assertEquals("HMAC-SHA256%2B[REDACTED]",
                PaymosRedactor.redactSecrets("HMAC-SHA256%2Bpk_test_k:c2ln"));
        assertEquals("HMAC-SHA256%0A[REDACTED]",
                PaymosRedactor.redactSecrets("HMAC-SHA256%0Apk_test_k:c2ln"));
        assertEquals("HMAC-SHA256\\n[REDACTED]",
                PaymosRedactor.redactSecrets("HMAC-SHA256\\npk_test_k:c2ln"));
        assertEquals("HMAC-SHA256\n[REDACTED]",
                PaymosRedactor.redactSecrets("HMAC-SHA256\npk_test_k:c2ln"));
        assertEquals("v1\n=\n[REDACTED]",
                PaymosRedactor.redactSecrets("v1\n=\n0123456789abcdef0123456789abcdef"));

        // M4: Symbol-bearing secrets redacted while bare prefixes and masked placeholders remain intact
        assertEquals("[REDACTED]", PaymosRedactor.redactSecrets("sk_live_!secret99"));
        assertEquals("err [REDACTED] done", PaymosRedactor.redactSecrets("err sk_live_abc@def$99 done"));
        assertEquals("Secret must start with sk_live_ or sk_test_.",
                PaymosRedactor.redactSecrets("Secret must start with sk_live_ or sk_test_."));
        assertEquals("Masked sk_live_****.", PaymosRedactor.redactSecrets("Masked sk_live_****."));
    }

    @Test
    void problemDetailsAndFieldErrorConstructorsSanitizeAndRejectBadInputs() {
        // M5: Direct record construction sanitizes secrets/controls and fills blank title/detail defaults
        PaymosProblemDetails direct = new PaymosProblemDetails(
                "about:blank",
                "   ",
                400,
                "Failed sk_test_secret1\r\ninjected",
                "validation_failed",
                "  field_a\n ",
                "trace\u001B[31m1",
                java.util.List.of(new PaymosProblemDetails.FieldError(
                        "field_required", "addr\t", "Bad whsec_abc12\nline"))
        );
        assertEquals("Bad Request", direct.title());
        assertEquals("Failed [REDACTED]  injected", direct.detail());
        assertEquals("field_a", direct.field());
        assertEquals("trace1", direct.traceId());
        assertEquals("addr", direct.errors().get(0).field());
        assertEquals("Bad [REDACTED] line", direct.errors().get(0).message());

        // Blank detail defaults to title
        PaymosProblemDetails blankDetail = new PaymosProblemDetails(
                "about:blank", "Custom Title", 422, "   ", null, null, null, java.util.List.of());
        assertEquals("Custom Title", blankDetail.detail());

        // Rejects unpaired UTF-16 surrogates in both PaymosProblemDetails and FieldError
        assertThrows(IllegalArgumentException.class, () -> new PaymosProblemDetails(
                "about:blank", "Bad \uD800", 400, "Detail", null, null, null, java.util.List.of()));
        assertThrows(IllegalArgumentException.class, () -> new PaymosProblemDetails(
                "about:blank", "Bad", 400, "Detail \uDC00", null, null, null, java.util.List.of()));
        assertThrows(IllegalArgumentException.class, () -> new PaymosProblemDetails.FieldError(
                "field_required", "addr", "Bad \uD800 msg"));
        assertThrows(IllegalArgumentException.class, () -> new PaymosProblemDetails.FieldError(
                "field_required", "addr", "   "));
    }
}
