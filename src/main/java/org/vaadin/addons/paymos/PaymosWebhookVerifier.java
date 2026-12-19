package org.vaadin.addons.paymos;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Fail-closed offline constant-time verifier and test-header generator for Paymos
 * {@code X-Webhook-Signature} headers.
 *
 * <p>Implements the exact Paymos webhook verification contract:
 * <ul>
 *   <li>Header: strictly {@code X-Webhook-Signature} ({@code t={unix},v1={64-lower-hex}[,v1=...]})
 *       with strict header-map alias rejection</li>
 *   <li>Signing secret: strict lowercase {@code whsec_*} prefix, supporting primary + optional
 *       rotated previous secret</li>
 *   <li>Signed payload: {@code HMAC-SHA256(secret, "{t}.{raw_utf8_body}")}</li>
 *   <li>Constant-time {@link MessageDigest#isEqual(byte[], byte[])} evaluated across ALL
 *       {@code (secret, v1)} pairs without early exit</li>
 *   <li>Replay protection tolerance strictly bounded to {@code 0..86400} seconds</li>
 *   <li>Bounded raw payload cap ({@value #MAX_PAYLOAD_BYTES} bytes) and header cap
 *       ({@value #MAX_HEADER_BYTES} bytes)</li>
 * </ul>
 */
public final class PaymosWebhookVerifier {

    /** Strict lowercase prefix required for Paymos webhook signing secrets. */
    public static final String WEBHOOK_SECRET_PREFIX = "whsec_";

    /** Maximum accepted {@code v1=} signature entries per header. */
    public static final int MAX_V1_SIGNATURES = 16;

    /** Maximum accepted candidate signing secrets per verification call. */
    public static final int MAX_SECRETS = 16;

    /** Maximum accepted signing secret length in characters. */
    public static final int MAX_SECRET_LENGTH = 512;

    /** Maximum accepted {@code X-Webhook-Signature} header size in UTF-8 bytes. */
    public static final int MAX_HEADER_BYTES = PaymosCatalog.MAX_WEBHOOK_HEADER_BYTES;

    /** Maximum accepted raw webhook body size in bytes (1 MiB). */
    public static final int MAX_PAYLOAD_BYTES = PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES;

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();

    private PaymosWebhookVerifier() {
    }

    /** Specific fail-closed reason a webhook verification failed. */
    public enum FailureReason {
        /** Missing, blank, non-{@code whsec_*}, or malformed webhook signing secret. */
        INVALID_SECRET,
        /** More than {@value #MAX_SECRETS} candidate secrets supplied. */
        TOO_MANY_SECRETS,
        /** Invalid or non-positive current clock epoch timestamp. */
        INVALID_CLOCK,
        /** Tolerance window outside {@code 0..86400} seconds. */
        INVALID_TOLERANCE,
        /** Null payload or payload containing unpaired UTF-16 surrogates. */
        INVALID_PAYLOAD,
        /** Raw payload exceeds {@value #MAX_PAYLOAD_BYTES} bytes. */
        PAYLOAD_TOO_LARGE,
        /** Non-canonical webhook signature header alias present in HTTP header map. */
        FORBIDDEN_HEADER_ALIAS,
        /** Missing, duplicate, oversized, or syntactically invalid {@code X-Webhook-Signature}. */
        MALFORMED_HEADER,
        /** Webhook timestamp {@code t} outside allowed replay tolerance window. */
        TIMESTAMP_SKEW,
        /** Constant-time HMAC comparison failed for every {@code (secret, v1)} pair. */
        SIGNATURE_MISMATCH,
        /** Signature matched, but raw payload is not a valid canonical webhook event JSON envelope. */
        INVALID_ENVELOPE
    }

    /**
     * Parsed canonical Paymos webhook event envelope.
     *
     * @param eventId unique event identifier ({@code evt_*})
     * @param eventType event type (for example {@code invoice.paid})
     * @param version schema version integer ({@code >= 1})
     * @param occurredAt positive Unix seconds timestamp when the event occurred
     * @param data immutable JSON object payload
     */
    public record ParsedEvent(
            String eventId,
            String eventType,
            int version,
            long occurredAt,
            Map<String, Object> data
    ) {
    }

    /**
     * Structured outcome of verifying a Paymos {@code X-Webhook-Signature} header and raw body.
     *
     * @param valid {@code true} if signature and replay checks passed
     * @param reason failure classification when {@code valid} is {@code false}
     * @param message redacted human-readable verification status message
     * @param timestamp parsed webhook timestamp {@code t} when header parsing succeeded
     * @param matchedSecretIndex zero-based index of the matched secret when valid
     * @param matchedSignatureIndex zero-based index of the matched {@code v1=} entry when valid
     * @param event parsed canonical event envelope when payload is valid JSON envelope, else {@code null}
     */
    public record VerificationResult(
            boolean valid,
            FailureReason reason,
            String message,
            Long timestamp,
            Integer matchedSecretIndex,
            Integer matchedSignatureIndex,
            ParsedEvent event
    ) {
        /**
         * Creates a successful verification result.
         *
         * @param timestamp verified header timestamp
         * @param secretIndex matched secret index
         * @param signatureIndex matched {@code v1=} entry index
         * @param event parsed event envelope or {@code null}
         * @param message safe status message
         * @return valid {@link VerificationResult}
         */
        public static VerificationResult ok(
                long timestamp,
                int secretIndex,
                int signatureIndex,
                ParsedEvent event,
                String message
        ) {
            return new VerificationResult(true, null, message, timestamp, secretIndex, signatureIndex, event);
        }

        /**
         * Creates a failed verification result.
         *
         * @param reason specific fail-closed reason
         * @param message safe error description without secrets
         * @param timestamp parsed header timestamp if available, else {@code null}
         * @return invalid {@link VerificationResult}
         */
        public static VerificationResult fail(FailureReason reason, String message, Long timestamp) {
            return new VerificationResult(false, reason, message, timestamp, null, null, null);
        }
    }

    private record ParsedHeader(long timestamp, List<byte[]> validDigests) {
    }

    private record HeaderExtraction(String signatureHeader, FailureReason failureReason, String failureMessage) {
    }

    /**
     * Verifies a webhook using one {@code whsec_*} secret, current UTC clock, and the default 300s tolerance.
     *
     * @param secret primary {@code whsec_*} signing secret
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param rawBody exact raw HTTP body bytes
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verify(String secret, String signatureHeader, byte[] rawBody) {
        return verify(
                secret,
                null,
                signatureHeader,
                rawBody,
                Long.valueOf(Instant.now().getEpochSecond()),
                Long.valueOf(PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        );
    }

    /**
     * Verifies a webhook using primary and optional rotated previous {@code whsec_*} secrets
     * against the current UTC clock and default 300s tolerance.
     *
     * @param primarySecret primary {@code whsec_*} secret
     * @param previousSecret optional rotated previous {@code whsec_*} secret (or {@code null})
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param rawBody exact raw HTTP body bytes
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody
    ) {
        return verify(
                primarySecret,
                previousSecret,
                signatureHeader,
                rawBody,
                Long.valueOf(Instant.now().getEpochSecond()),
                Long.valueOf(PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        );
    }

    /**
     * Verifies a webhook using a single {@code whsec_*} secret with explicit clock and tolerance window.
     *
     * @param secret primary {@code whsec_*} secret
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param rawBody exact raw HTTP body bytes
     * @param nowSeconds current epoch timestamp in seconds
     * @param toleranceSeconds replay tolerance in seconds ({@code 0..86400})
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verify(
            String secret,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        return verify(
                secret,
                null,
                signatureHeader,
                rawBody,
                Long.valueOf(nowSeconds),
                Long.valueOf(toleranceSeconds)
        );
    }

    /**
     * Verifies a webhook from a UTF-8 {@link String} body, checking string length against
     * {@value #MAX_PAYLOAD_BYTES} and unpaired UTF-16 surrogates before allocating UTF-8 bytes.
     *
     * @param primarySecret primary {@code whsec_*} secret
     * @param previousSecret optional rotated previous {@code whsec_*} secret (or {@code null})
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param rawBody exact raw UTF-8 payload string
     * @param nowSeconds current epoch timestamp in seconds
     * @param toleranceSeconds replay tolerance in seconds ({@code 0..86400})
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            String rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        if (rawBody == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload must not be null.",
                    null
            );
        }
        if (rawBody.length() > MAX_PAYLOAD_BYTES) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size (" + MAX_PAYLOAD_BYTES + " bytes).",
                    null
            );
        }
        if (PaymosRedactor.containsUnpairedSurrogate(rawBody)) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload must not contain unpaired UTF-16 surrogates.",
                    null
            );
        }
        byte[] payloadBytes = rawBody.getBytes(StandardCharsets.UTF_8);
        return verify(primarySecret, previousSecret, signatureHeader, payloadBytes, nowSeconds, toleranceSeconds);
    }

    /**
     * Verifies a webhook using primary and optional rotated previous {@code whsec_*} secrets.
     *
     * @param primarySecret primary {@code whsec_*} secret
     * @param previousSecret optional rotated previous {@code whsec_*} secret (or {@code null})
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param rawBody exact raw HTTP body bytes
     * @param nowSeconds current epoch timestamp in seconds
     * @param toleranceSeconds replay tolerance in seconds ({@code 0..86400})
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        if (!isValidSecret(primarySecret)) {
            return VerificationResult.fail(
                    FailureReason.INVALID_SECRET,
                    "A valid whsec_* webhook signing secret without whitespace or control characters is required.",
                    null
            );
        }
        List<String> candidateSecrets = new ArrayList<>(2);
        candidateSecrets.add(primarySecret);
        if (previousSecret != null) {
            if (!isValidSecret(previousSecret)) {
                return VerificationResult.fail(
                        FailureReason.INVALID_SECRET,
                        "previousSecret must be null or a valid whsec_* secret without whitespace or control characters.",
                        null
                );
            }
            candidateSecrets.add(previousSecret);
        }
        return verify(candidateSecrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds);
    }

    /**
     * Verifies a webhook from an HTTP single-value header map, enforcing strict
     * {@code X-Webhook-Signature} extraction and rejecting forbidden signature header aliases
     * or duplicate signature headers.
     *
     * @param primarySecret primary {@code whsec_*} secret
     * @param previousSecret optional rotated previous {@code whsec_*} secret (or {@code null})
     * @param headers HTTP request headers map
     * @param rawBody exact raw HTTP body bytes
     * @param nowSeconds current epoch timestamp in seconds
     * @param toleranceSeconds replay tolerance in seconds ({@code 0..86400})
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verifyHeaders(
            String primarySecret,
            String previousSecret,
            Map<String, String> headers,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        HeaderExtraction extracted = extractFromSingleValueHeaders(headers);
        if (extracted.failureReason() != null) {
            return VerificationResult.fail(extracted.failureReason(), extracted.failureMessage(), null);
        }
        return verify(primarySecret, previousSecret, extracted.signatureHeader(), rawBody, nowSeconds, toleranceSeconds);
    }

    /**
     * Verifies a webhook from a multi-value HTTP header map (such as Servlet or JDK HTTP headers),
     * enforcing strict {@code X-Webhook-Signature} extraction and rejecting forbidden header aliases
     * or duplicate signature headers.
     *
     * @param primarySecret primary {@code whsec_*} secret
     * @param previousSecret optional rotated previous {@code whsec_*} secret (or {@code null})
     * @param headers HTTP multi-value request headers map
     * @param rawBody exact raw HTTP body bytes
     * @param nowSeconds current epoch timestamp in seconds
     * @param toleranceSeconds replay tolerance in seconds ({@code 0..86400})
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verifyMultiHeaders(
            String primarySecret,
            String previousSecret,
            Map<String, List<String>> headers,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        HeaderExtraction extracted = extractFromMultiValueHeaders(headers);
        if (extracted.failureReason() != null) {
            return VerificationResult.fail(extracted.failureReason(), extracted.failureMessage(), null);
        }
        return verify(primarySecret, previousSecret, extracted.signatureHeader(), rawBody, nowSeconds, toleranceSeconds);
    }

    /**
     * Verifies a webhook against one or more candidate {@code whsec_*} secrets in fail-closed
     * constant time across ALL {@code (secret, v1)} pairs with ZERO early exit and bitwise
     * {@code |=} / {@code &} (no short-circuiting).
     *
     * @param secrets non-empty list of {@code whsec_*} secrets (up to {@value #MAX_SECRETS})
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param rawBody exact raw HTTP body bytes
     * @param nowSeconds current epoch timestamp in seconds
     * @param toleranceSeconds replay tolerance in seconds ({@code 0..86400})
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        if (secrets == null || secrets.isEmpty()) {
            return VerificationResult.fail(
                    FailureReason.INVALID_SECRET,
                    "At least one valid whsec_* webhook signing secret is required.",
                    null
            );
        }
        if (secrets.size() > MAX_SECRETS) {
            return VerificationResult.fail(
                    FailureReason.TOO_MANY_SECRETS,
                    "Too many webhook signing secrets configured (maximum " + MAX_SECRETS + ").",
                    null
            );
        }
        List<byte[]> secretBytesList = new ArrayList<>(secrets.size());
        for (String s : secrets) {
            if (!isValidSecret(s)) {
                return VerificationResult.fail(
                        FailureReason.INVALID_SECRET,
                        "Every configured webhook signing secret must start with whsec_ without whitespace or control characters.",
                        null
                );
            }
            secretBytesList.add(s.getBytes(StandardCharsets.UTF_8));
        }

        if (nowSeconds == null || nowSeconds <= 0L || nowSeconds > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            return VerificationResult.fail(
                    FailureReason.INVALID_CLOCK,
                    "Current epoch timestamp must be a positive 1..12-digit Unix timestamp.",
                    null
            );
        }
        if (toleranceSeconds == null
                || toleranceSeconds < PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS
                || toleranceSeconds > PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS) {
            return VerificationResult.fail(
                    FailureReason.INVALID_TOLERANCE,
                    "Webhook tolerance must be between "
                            + PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS + " and "
                            + PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS + " seconds.",
                    null
            );
        }
        if (rawBody == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload bytes must not be null.",
                    null
            );
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size (" + MAX_PAYLOAD_BYTES + " bytes).",
                    null
            );
        }

        ParsedHeader parsed = parseHeader(signatureHeader);
        if (parsed == null) {
            return VerificationResult.fail(
                    FailureReason.MALFORMED_HEADER,
                    "Header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER
                            + " must contain one positive t=<unix> timestamp and 1..16 v1=<64-lower-hex> signatures.",
                    null
            );
        }

        if (isOutsideTolerance(nowSeconds, parsed.timestamp(), toleranceSeconds)) {
            return VerificationResult.fail(
                    FailureReason.TIMESTAMP_SKEW,
                    "Webhook timestamp " + parsed.timestamp()
                            + " is outside the allowed tolerance window (" + toleranceSeconds + "s).",
                    parsed.timestamp()
            );
        }

        // Evaluate EVERY (secret, v1) pair with constant-time MessageDigest.isEqual.
        // Zero early exit and bitwise |= / & so no short-circuiting ever occurs.
        boolean anyMatched = false;
        int matchedSecretIndex = -1;
        int matchedSignatureIndex = -1;
        List<byte[]> digests = parsed.validDigests();
        for (int sIdx = 0; sIdx < secretBytesList.size(); sIdx++) {
            byte[] expected = computeHmac(secretBytesList.get(sIdx), parsed.timestamp(), rawBody);
            for (int vIdx = 0; vIdx < digests.size(); vIdx++) {
                boolean equal = MessageDigest.isEqual(digests.get(vIdx), expected);
                boolean firstMatch = equal & (matchedSecretIndex < 0);
                anyMatched |= equal;
                if (firstMatch) {
                    matchedSecretIndex = sIdx;
                    matchedSignatureIndex = vIdx;
                }
            }
        }

        if (!anyMatched) {
            return VerificationResult.fail(
                    FailureReason.SIGNATURE_MISMATCH,
                    "None of the v1 signatures in " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER
                            + " matched the exact raw payload.",
                    parsed.timestamp()
            );
        }

        ParsedEvent event = tryParseEnvelope(rawBody);
        String msg = "Signature valid (t=" + parsed.timestamp()
                + ", matched secret #" + (matchedSecretIndex + 1)
                + ", v1 #" + (matchedSignatureIndex + 1) + ").";
        return VerificationResult.ok(parsed.timestamp(), matchedSecretIndex, matchedSignatureIndex, event, msg);
    }

    /**
     * Verifies the signature AND requires the payload to parse as a valid canonical Paymos webhook event envelope.
     *
     * @param secrets candidate {@code whsec_*} signing secrets
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param rawBody exact raw HTTP body bytes
     * @param nowSeconds current epoch timestamp in seconds
     * @param toleranceSeconds replay tolerance in seconds ({@code 0..86400})
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verifyAndParseEnvelope(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        VerificationResult result = verify(secrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds);
        if (!result.valid()) {
            return result;
        }
        if (result.event() == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_ENVELOPE,
                    "Signature matched, but payload is not a valid Paymos webhook event JSON envelope.",
                    result.timestamp()
            );
        }
        return result;
    }

    /**
     * Verifies the signature from a UTF-8 string body AND requires a valid canonical Paymos webhook event envelope.
     *
     * @param primarySecret primary {@code whsec_*} secret
     * @param previousSecret optional rotated previous {@code whsec_*} secret (or {@code null})
     * @param signatureHeader exact {@code X-Webhook-Signature} header value
     * @param rawBody exact raw UTF-8 payload string
     * @param nowSeconds current epoch timestamp in seconds
     * @param toleranceSeconds replay tolerance in seconds ({@code 0..86400})
     * @return structured {@link VerificationResult}
     */
    public static VerificationResult verifyAndParseEnvelope(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            String rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        VerificationResult result = verify(
                primarySecret, previousSecret, signatureHeader, rawBody, nowSeconds, toleranceSeconds);
        if (!result.valid()) {
            return result;
        }
        if (result.event() == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_ENVELOPE,
                    "Signature matched, but payload is not a valid Paymos webhook event JSON envelope.",
                    result.timestamp()
            );
        }
        return result;
    }

    /**
     * Generates a valid {@code X-Webhook-Signature} header ({@code t={unix},v1={64-lower-hex}}) for offline tests.
     *
     * @param secret valid {@code whsec_*} signing secret
     * @param rawBody exact raw UTF-8 body bytes
     * @param timestampSeconds positive Unix timestamp in seconds
     * @return formatted {@code X-Webhook-Signature} header value
     */
    public static String generateHeader(String secret, byte[] rawBody, long timestampSeconds) {
        if (!isValidSecret(secret)) {
            throw new IllegalArgumentException(
                    "Webhook signing secret must start with whsec_ without whitespace, control characters, or unpaired surrogates.");
        }
        PaymosSigner.validateTimestamp(timestampSeconds);
        if (rawBody == null) {
            throw new IllegalArgumentException("Webhook raw payload must not be null.");
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        byte[] digest = computeHmac(secret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody);
        return "t=" + timestampSeconds + ",v1=" + LOWER_HEX.formatHex(digest);
    }

    /**
     * Generates a dual-{@code v1=} rotation header signed with both primary and previous {@code whsec_*} secrets.
     *
     * @param primarySecret primary {@code whsec_*} signing secret
     * @param previousSecret previous {@code whsec_*} signing secret
     * @param rawBody exact raw UTF-8 body bytes
     * @param timestampSeconds positive Unix timestamp in seconds
     * @return formatted dual-{@code v1=} {@code X-Webhook-Signature} header value
     */
    public static String generateRotatedHeader(
            String primarySecret,
            String previousSecret,
            byte[] rawBody,
            long timestampSeconds
    ) {
        if (!isValidSecret(primarySecret) || !isValidSecret(previousSecret)) {
            throw new IllegalArgumentException(
                    "Both primary and previous webhook secrets must start with whsec_ without whitespace or control characters.");
        }
        PaymosSigner.validateTimestamp(timestampSeconds);
        if (rawBody == null) {
            throw new IllegalArgumentException("Webhook raw payload must not be null.");
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        String first = LOWER_HEX.formatHex(
                computeHmac(primarySecret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody));
        String second = LOWER_HEX.formatHex(
                computeHmac(previousSecret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody));
        return "t=" + timestampSeconds + ",v1=" + first + ",v1=" + second;
    }

    /**
     * Returns {@code true} if and only if {@code secret} starts with strict lowercase {@code whsec_},
     * has a non-empty suffix, fits within {@value #MAX_SECRET_LENGTH} characters, and contains only
     * printable non-whitespace ASCII characters.
     *
     * @param secret candidate webhook signing secret
     * @return {@code true} when strictly valid
     */
    public static boolean isValidSecret(String secret) {
        return secret != null
                && secret.startsWith(WEBHOOK_SECRET_PREFIX)
                && secret.length() > WEBHOOK_SECRET_PREFIX.length()
                && secret.length() <= MAX_SECRET_LENGTH
                && !PaymosRedactor.containsWhitespaceOrControl(secret)
                && !PaymosRedactor.containsUnpairedSurrogate(secret)
                && PaymosCheckoutUrl.isPrintableAsciiOnly(secret);
    }

    private static HeaderExtraction extractFromSingleValueHeaders(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        String foundValue = null;
        int matchCount = 0;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String rawName = entry.getKey();
            if (!isValidHttpHeaderName(rawName)) {
                return new HeaderExtraction(null, FailureReason.MALFORMED_HEADER, "Header map contains an invalid header name.");
            }
            String lower = rawName.toLowerCase(Locale.ROOT);
            if (isForbiddenSignatureAlias(lower)) {
                return new HeaderExtraction(
                        null,
                        FailureReason.FORBIDDEN_HEADER_ALIAS,
                        "Non-canonical webhook signature header alias rejected; only "
                                + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is permitted."
                );
            }
            if ("x-webhook-signature".equals(lower)) {
                matchCount++;
                foundValue = entry.getValue();
            }
        }
        if (matchCount == 0) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        if (matchCount > 1) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Duplicate " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " headers are not permitted."
            );
        }
        return new HeaderExtraction(foundValue, null, null);
    }

    private static HeaderExtraction extractFromMultiValueHeaders(Map<String, List<String>> headers) {
        if (headers == null || headers.isEmpty()) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        String foundValue = null;
        int totalValues = 0;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            String rawName = entry.getKey();
            if (!isValidHttpHeaderName(rawName)) {
                return new HeaderExtraction(null, FailureReason.MALFORMED_HEADER, "Header map contains an invalid header name.");
            }
            String lower = rawName.toLowerCase(Locale.ROOT);
            if (isForbiddenSignatureAlias(lower)) {
                return new HeaderExtraction(
                        null,
                        FailureReason.FORBIDDEN_HEADER_ALIAS,
                        "Non-canonical webhook signature header alias rejected; only "
                                + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is permitted."
                );
            }
            if ("x-webhook-signature".equals(lower)) {
                List<String> values = entry.getValue();
                if (values == null || values.isEmpty()) {
                    return new HeaderExtraction(
                            null,
                            FailureReason.MALFORMED_HEADER,
                            "Header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " must contain exactly one value."
                    );
                }
                totalValues += values.size();
                if (values.size() == 1) {
                    foundValue = values.get(0);
                }
            }
        }
        if (totalValues == 0) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        if (totalValues > 1) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Multiple " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " values are not permitted."
            );
        }
        return new HeaderExtraction(foundValue, null, null);
    }

    private static boolean isValidHttpHeaderName(String name) {
        if (name == null
                || name.isEmpty()
                || name.length() > 256
                || PaymosRedactor.containsWhitespaceOrControl(name)
                || PaymosRedactor.containsUnpairedSurrogate(name)) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean tchar = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '!' || c == '#' || c == '$' || c == '%' || c == '&'
                    || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.'
                    || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
            if (!tchar) {
                return false;
            }
        }
        return true;
    }

    private static boolean isForbiddenSignatureAlias(String lowerHeaderName) {
        if ("x-webhook-signature".equals(lowerHeaderName)) {
            return false;
        }
        String normalized = lowerHeaderName.replace('_', '-');
        if ("x-webhook-signature".equals(normalized)
                || normalized.contains("webhook-signature")
                || normalized.equals("x-webhook-sig")
                || normalized.equals("webhook-sig")
                || normalized.equals("x-signature")) {
            return true;
        }
        // Reject any paymos-prefixed signature or webhook alias header (never accept aliases).
        return normalized.contains("paymos")
                && (normalized.contains("signature")
                        || normalized.contains("webhook")
                        || normalized.contains("sig"));
    }

    private static ParsedEvent tryParseEnvelope(byte[] rawBody) {
        final String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(rawBody))
                    .toString();
        } catch (CharacterCodingException ex) {
            return null;
        }
        String jsonText = text.startsWith("\uFEFF") ? text.substring(1) : text;
        try {
            Map<String, Object> root = PaymosJson.parseObject(jsonText);
            String eventId = PaymosJson.getString(root, "event_id");
            String eventType = PaymosJson.getString(root, "event_type");
            Long version = PaymosJson.getLong(root, "version");
            Long occurredAt = PaymosJson.getLong(root, "occurred_at");
            Map<String, Object> data = PaymosJson.getObject(root, "data");
            if (eventId == null
                    || PaymosRedactor.containsWhitespaceOrControl(eventId)
                    || eventType == null || eventType.isBlank() || PaymosRedactor.containsControlChar(eventType)
                    || version == null || version < 1L || version > Integer.MAX_VALUE
                    || occurredAt == null || occurredAt <= 0L || occurredAt > PaymosCatalog.MAX_UNIX_TIMESTAMP
                    || data == null) {
                return null;
            }
            String safeEventId;
            try {
                safeEventId = PaymosCheckoutUrl.validateSafeIdentifier(eventId, "event_id");
            } catch (IllegalArgumentException ex) {
                return null;
            }
            if (!safeEventId.equals(eventId)) {
                return null;
            }
            return new ParsedEvent(safeEventId, eventType, version.intValue(), occurredAt, data);
        } catch (PaymosJson.JsonException ex) {
            return null;
        }
    }

    private static boolean isOutsideTolerance(long nowSeconds, long timestampSeconds, long toleranceSeconds) {
        BigInteger diff = BigInteger.valueOf(nowSeconds).subtract(BigInteger.valueOf(timestampSeconds)).abs();
        return diff.compareTo(BigInteger.valueOf(toleranceSeconds)) > 0;
    }

    private static byte[] computeHmac(byte[] secretBytes, long timestampSeconds, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secretBytes, HMAC_ALGORITHM));
            mac.update((timestampSeconds + ".").getBytes(StandardCharsets.US_ASCII));
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    private static ParsedHeader parseHeader(String header) {
        if (header == null || header.isEmpty()) {
            return null;
        }
        if (header.length() > MAX_HEADER_BYTES
                || header.getBytes(StandardCharsets.UTF_8).length > MAX_HEADER_BYTES) {
            return null;
        }
        if (PaymosRedactor.containsControlChar(header) || !PaymosCheckoutUrl.isPrintableAsciiOnly(header)) {
            return null;
        }

        String[] parts = header.split(",", -1);
        Long timestamp = null;
        int timestampCount = 0;
        List<byte[]> validDigests = new ArrayList<>();

        for (String part : parts) {
            if (part.isEmpty()) {
                return null;
            }
            int eq = part.indexOf('=');
            if (eq < 1 || eq == part.length() - 1) {
                return null;
            }
            String key = part.substring(0, eq);
            String value = part.substring(eq + 1);

            if ("t".equals(key)) {
                timestampCount++;
                if (timestampCount > 1 || !PaymosSigner.isCanonicalPositiveTimestamp(value)) {
                    return null;
                }
                timestamp = Long.parseLong(value);
            } else if ("v1".equals(key)) {
                if (validDigests.size() >= MAX_V1_SIGNATURES || !isSixtyFourLowerHex(value)) {
                    return null;
                }
                validDigests.add(LOWER_HEX.parseHex(value));
            } else {
                return null;
            }
        }

        if (timestamp == null || timestamp <= 0L || timestampCount != 1 || validDigests.isEmpty()) {
            return null;
        }
        return new ParsedHeader(timestamp, List.copyOf(validDigests));
    }

    private static boolean isSixtyFourLowerHex(String value) {
        if (value == null || value.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                return false;
            }
        }
        return true;
    }
}
