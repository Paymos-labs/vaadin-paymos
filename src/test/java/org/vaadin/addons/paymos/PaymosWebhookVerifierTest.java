package org.vaadin.addons.paymos;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Comprehensive tests for {@link PaymosWebhookVerifier}: constant-time verification, dual secret
 * rotation, replay tolerance boundaries (0..86400s), payload bounds, and header alias rejection.
 */
final class PaymosWebhookVerifierTest {

    private static final String SAMPLE_BODY =
            "{\"event_id\":\"evt_99\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_99\",\"status\":\"paid\"}}";

    @Test
    void primaryAndRotatedPreviousWhsecSecretsBothVerify() {
        String primary = "whsec_primary_key1";
        String previous = "whsec_previous_key2";
        byte[] bodyBytes = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);

        String rotatedHeader = PaymosWebhookVerifier.generateRotatedHeader(primary, previous, bodyBytes, 1700000000L);
        PaymosWebhookVerifier.VerificationResult rPrimary = PaymosWebhookVerifier.verifyAndParseEnvelope(
                primary, previous, rotatedHeader, SAMPLE_BODY, 1700000000L, 300L);
        assertTrue(rPrimary.valid());
        assertEquals(0, rPrimary.matchedSecretIndex());
        assertEquals(0, rPrimary.matchedSignatureIndex());

        String oldOnlyHeader = PaymosWebhookVerifier.generateHeader(previous, bodyBytes, 1700000000L);
        PaymosWebhookVerifier.VerificationResult rPrev = PaymosWebhookVerifier.verifyAndParseEnvelope(
                primary, previous, oldOnlyHeader, SAMPLE_BODY, 1700000000L, 300L);
        assertTrue(rPrev.valid());
        assertEquals(1, rPrev.matchedSecretIndex());
        assertEquals(0, rPrev.matchedSignatureIndex());
    }

    @Test
    void strictWhsecPrefixRequiredForSecrets() {
        byte[] bodyBytes = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String validHeader = PaymosWebhookVerifier.generateHeader("whsec_valid_1", bodyBytes, 1700000000L);

        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_SECRET,
                PaymosWebhookVerifier.verify("plain_secret", validHeader, bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_SECRET,
                PaymosWebhookVerifier.verify("WHSEC_upper", validHeader, bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_SECRET,
                PaymosWebhookVerifier.verify("whsec_", validHeader, bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_SECRET,
                PaymosWebhookVerifier.verify("whsec_valid_1", "", validHeader, bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_SECRET,
                PaymosWebhookVerifier.verify(" whsec_valid_1 ", validHeader, bodyBytes, 1700000000L, 300L).reason());
    }

    @Test
    void replayToleranceEnforcesExactZeroTo86400Bounds() {
        byte[] bodyBytes = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String header = PaymosWebhookVerifier.generateHeader("whsec_valid_1", bodyBytes, 1700000000L);

        // tolerance = 0: exact match succeeds, +/- 1s fails
        assertTrue(PaymosWebhookVerifier.verify("whsec_valid_1", header, bodyBytes, 1700000000L, 0L).valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW,
                PaymosWebhookVerifier.verify("whsec_valid_1", header, bodyBytes, 1700000001L, 0L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW,
                PaymosWebhookVerifier.verify("whsec_valid_1", header, bodyBytes, 1699999999L, 0L).reason());

        // tolerance = 86400: exact boundary succeeds, +1s fails
        assertTrue(PaymosWebhookVerifier.verify("whsec_valid_1", header, bodyBytes, 1700086400L, 86400L).valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW,
                PaymosWebhookVerifier.verify("whsec_valid_1", header, bodyBytes, 1700086401L, 86400L).reason());

        // tolerance < 0 or > 86400 fails closed with INVALID_TOLERANCE
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_TOLERANCE,
                PaymosWebhookVerifier.verify("whsec_valid_1", header, bodyBytes, 1700000000L, -1L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_TOLERANCE,
                PaymosWebhookVerifier.verify("whsec_valid_1", header, bodyBytes, 1700000000L, 86401L).reason());
    }

    @Test
    void malformedHeadersAndOversizedPayloadsFailClosed() {
        byte[] bodyBytes = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String goodHeader = PaymosWebhookVerifier.generateHeader("whsec_valid_1", bodyBytes, 1700000000L);
        String upperHex = goodHeader.substring(0, goodHeader.indexOf("v1=") + 3)
                + goodHeader.substring(goodHeader.indexOf("v1=") + 3).toUpperCase();

        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify("whsec_valid_1", upperHex, bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify("whsec_valid_1", "t=0,v1=" + "a".repeat(64), bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify("whsec_valid_1", "t=01700000000,v1=" + "a".repeat(64), bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify("whsec_valid_1", goodHeader + ",t=1700000000", bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify("whsec_valid_1", "t=1700000000,v1=abcd", bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify("whsec_valid_1", goodHeader + ",v2=" + "a".repeat(64), bodyBytes, 1700000000L, 300L).reason());

        // Tampered payload fails with SIGNATURE_MISMATCH
        byte[] tampered = SAMPLE_BODY.replace("inv_99", "inv_98").getBytes(StandardCharsets.UTF_8);
        assertEquals(PaymosWebhookVerifier.FailureReason.SIGNATURE_MISMATCH,
                PaymosWebhookVerifier.verify("whsec_valid_1", goodHeader, tampered, 1700000000L, 300L).reason());

        // Oversized payload > 1 MiB fails closed
        byte[] huge = new byte[PaymosWebhookVerifier.MAX_PAYLOAD_BYTES + 1];
        assertEquals(PaymosWebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE,
                PaymosWebhookVerifier.verify("whsec_valid_1", goodHeader, huge, 1700000000L, 300L).reason());
    }

    @Test
    void headerMapExtractionRejectsForbiddenAliasesAndDuplicates() {
        byte[] bodyBytes = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String validHeader = PaymosWebhookVerifier.generateHeader("whsec_valid_1", bodyBytes, 1700000000L);

        // Canonical case-insensitive header works
        PaymosWebhookVerifier.VerificationResult ok = PaymosWebhookVerifier.verifyHeaders(
                "whsec_valid_1", null, Map.of("x-webhook-signature", validHeader), bodyBytes, 1700000000L, 300L);
        assertTrue(ok.valid());
        assertNotNull(ok.event());

        // Non-canonical alias headers fail closed even when X-Webhook-Signature is also present
        String forbiddenSigAlias = String.join("-", "X", "Paymos", "Signature");
        String forbiddenHookAlias = String.join("-", "X", "Paymos", "Webhook");

        assertEquals(PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS,
                PaymosWebhookVerifier.verifyHeaders(
                        "whsec_valid_1", null, Map.of(forbiddenSigAlias, validHeader), bodyBytes, 1700000000L, 300L).reason());

        Map<String, String> confused = new LinkedHashMap<>();
        confused.put("X-Webhook-Signature", validHeader);
        confused.put(forbiddenSigAlias, validHeader);
        assertEquals(PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS,
                PaymosWebhookVerifier.verifyHeaders("whsec_valid_1", null, confused, bodyBytes, 1700000000L, 300L).reason());

        assertEquals(PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS,
                PaymosWebhookVerifier.verifyMultiHeaders(
                        "whsec_valid_1", null,
                        Map.of(forbiddenHookAlias, List.of(validHeader)),
                        bodyBytes, 1700000000L, 300L).reason());

        // Duplicate canonical headers fail closed
        Map<String, String> dupSingle = new LinkedHashMap<>();
        dupSingle.put("X-Webhook-Signature", validHeader);
        dupSingle.put("x-webhook-signature", validHeader);
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verifyHeaders("whsec_valid_1", null, dupSingle, bodyBytes, 1700000000L, 300L).reason());

        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verifyMultiHeaders(
                        "whsec_valid_1", null,
                        Map.of("X-Webhook-Signature", List.of(validHeader, validHeader)),
                        bodyBytes, 1700000000L, 300L).reason());

        // L1: RFC 9110 illegal whitespace/control/unpaired-surrogate header names fail closed (no trimming)
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verifyHeaders(
                        "whsec_valid_1", null,
                        Map.of(" X-Webhook-Signature ", validHeader),
                        bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verifyHeaders(
                        "whsec_valid_1", null,
                        Map.of("X-Webhook-Signature\t", validHeader),
                        bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verifyHeaders(
                        "whsec_valid_1", null,
                        Map.of("Bad:Header", validHeader),
                        bodyBytes, 1700000000L, 300L).reason());

        // L1: Underscore and short signature aliases rejected via _ -> - normalization
        assertEquals(PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS,
                PaymosWebhookVerifier.verifyHeaders(
                        "whsec_valid_1", null,
                        Map.of("X_Webhook_Signature", validHeader),
                        bodyBytes, 1700000000L, 300L).reason());
        assertEquals(PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS,
                PaymosWebhookVerifier.verifyHeaders(
                        "whsec_valid_1", null,
                        Map.of("X-Webhook-Sig", validHeader),
                        bodyBytes, 1700000000L, 300L).reason());
        String underscorePaymosAlias = String.join("_", "X", "Paymos", "Signature");
        assertEquals(PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS,
                PaymosWebhookVerifier.verifyMultiHeaders(
                        "whsec_valid_1", null,
                        Map.of(underscorePaymosAlias, List.of(validHeader)),
                        bodyBytes, 1700000000L, 300L).reason());
    }

    @Test
    void utf8BomInSignedRawBodyStillParsesEnvelope() {
        String bomPayload = "\uFEFF" + SAMPLE_BODY;
        byte[] bomBytes = bomPayload.getBytes(StandardCharsets.UTF_8);
        String header = PaymosWebhookVerifier.generateHeader("whsec_valid_1", bomBytes, 1700000000L);

        PaymosWebhookVerifier.VerificationResult res = PaymosWebhookVerifier.verifyAndParseEnvelope(
                List.of("whsec_valid_1"), header, bomBytes, 1700000000L, 300L);
        assertTrue(res.valid());
        assertNotNull(res.event());
        assertEquals("evt_99", res.event().eventId());
        assertFalse(res.message().contains("whsec_valid_1"));
    }
}
