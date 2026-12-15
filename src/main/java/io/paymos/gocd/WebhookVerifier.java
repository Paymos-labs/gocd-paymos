package io.paymos.gocd;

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
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure JDK verifier and test-header generator for Paymos {@code X-Webhook-Signature} headers.
 *
 * <p>Implements the exact Paymos webhook verification contract:
 * <ul>
 *   <li>Header: {@code X-Webhook-Signature} ({@code t={unix},v1={64-lower-hex}[,v1=...]})</li>
 *   <li>Signed payload: {@code HMAC-SHA256(secret, "{t}.{raw_utf8_body}")}</li>
 *   <li>Supports dual-{@code v1=} rotation headers and multi-secret rotation lists</li>
 *   <li>Constant-time digest comparison via {@link MessageDigest#isEqual(byte[], byte[])}</li>
 *   <li>Overflow-safe replay tolerance check (rejects expired and future timestamps outside window)</li>
 *   <li>Never echoes webhook secrets in results or exceptions</li>
 * </ul>
 */
public final class WebhookVerifier {

    /** Canonical Paymos webhook signature HTTP header name. */
    public static final String SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Default replay protection tolerance window in seconds (5 minutes). */
    public static final long DEFAULT_TOLERANCE_SECONDS = 300L;

    /** Maximum accepted raw webhook payload size (1 MiB). */
    public static final int MAX_PAYLOAD_BYTES = 1024 * 1024;

    /** Maximum accepted {@code X-Webhook-Signature} header length in characters. */
    public static final int MAX_HEADER_LENGTH = 4096;

    /** Maximum accepted {@code v1=} signature entries per header. */
    public static final int MAX_V1_SIGNATURES = 16;

    private static final int MAX_HEADER_SEGMENTS = 32;
    private static final int MAX_SECRETS = 16;
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();

    private WebhookVerifier() {
    }

    /** Specific reason a webhook verification failed. */
    public enum FailureReason {
        EMPTY_SECRET,
        TOO_MANY_SECRETS,
        PAYLOAD_TOO_LARGE,
        MALFORMED_HEADER,
        TIMESTAMP_SKEW,
        SIGNATURE_MISMATCH,
        INVALID_ENVELOPE
    }

    /** Parsed canonical Paymos webhook event envelope. */
    public record ParsedEvent(
            String eventId,
            String eventType,
            int version,
            long occurredAt,
            Map<String, Object> data
    ) {
    }

    /** Outcome of verifying a Paymos {@code X-Webhook-Signature} header and raw body. */
    public record VerificationResult(
            boolean valid,
            FailureReason reason,
            String message,
            Long timestamp,
            Integer matchedSecretIndex,
            Integer matchedSignatureIndex,
            ParsedEvent event
    ) {
        public static VerificationResult ok(
                long timestamp,
                int secretIndex,
                int signatureIndex,
                ParsedEvent event,
                String message
        ) {
            return new VerificationResult(true, null, message, timestamp, secretIndex, signatureIndex, event);
        }

        public static VerificationResult fail(FailureReason reason, String message, Long timestamp) {
            return new VerificationResult(false, reason, message, timestamp, null, null, null);
        }
    }

    private record ParsedHeader(long timestamp, List<byte[]> validDigests) {
    }

    /**
     * Verifies a webhook with one secret using the current UTC clock and default 300s tolerance.
     */
    public static VerificationResult verify(String secret, String signatureHeader, byte[] rawBody) {
        return verify(
                secret == null ? List.of() : List.of(secret),
                signatureHeader,
                rawBody,
                Instant.now().getEpochSecond(),
                DEFAULT_TOLERANCE_SECONDS
        );
    }

    /**
     * Verifies a webhook with one secret using an explicit clock and replay tolerance window.
     */
    public static VerificationResult verify(
            String secret,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        return verify(
                secret == null ? List.of() : List.of(secret),
                signatureHeader,
                rawBody,
                nowSeconds,
                toleranceSeconds
        );
    }

    /**
     * Verifies a Paymos webhook header and raw UTF-8 body against one or more candidate secrets.
     *
     * @param secrets candidate webhook signing secrets
     * @param signatureHeader value of {@code X-Webhook-Signature}
     * @param rawBody exact raw UTF-8 request body bytes
     * @param nowSeconds current Unix timestamp in seconds
     * @param toleranceSeconds allowed replay/clock skew in seconds (must be {@code >= 0})
     * @return verification outcome
     */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        List<String> activeSecrets = new ArrayList<>();
        if (secrets != null) {
            for (String s : secrets) {
                if (s != null && !s.isBlank()) {
                    activeSecrets.add(s);
                }
            }
        }
        if (activeSecrets.isEmpty()) {
            return VerificationResult.fail(
                    FailureReason.EMPTY_SECRET,
                    "At least one non-empty webhook signing secret is required.",
                    null
            );
        }
        if (activeSecrets.size() > MAX_SECRETS) {
            return VerificationResult.fail(
                    FailureReason.TOO_MANY_SECRETS,
                    "Too many webhook signing secrets configured (maximum " + MAX_SECRETS + ").",
                    null
            );
        }

        byte[] payloadBytes = rawBody == null ? new byte[0] : rawBody;
        if (payloadBytes.length > MAX_PAYLOAD_BYTES) {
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
                    "Header " + SIGNATURE_HEADER
                            + " must contain exactly one t=<unix> timestamp and at least one v1=<64-lower-hex> signature.",
                    null
            );
        }

        if (toleranceSeconds < 0 || isOutsideTolerance(nowSeconds, parsed.timestamp(), toleranceSeconds)) {
            return VerificationResult.fail(
                    FailureReason.TIMESTAMP_SKEW,
                    "Webhook timestamp " + parsed.timestamp()
                            + " is outside the allowed tolerance window (" + toleranceSeconds + "s).",
                    parsed.timestamp()
            );
        }

        int matchedSecretIndex = -1;
        int matchedSignatureIndex = -1;
        List<byte[]> digests = parsed.validDigests();
        for (int sIdx = 0; sIdx < activeSecrets.size(); sIdx++) {
            byte[] expected = computeHmac(activeSecrets.get(sIdx), parsed.timestamp(), payloadBytes);
            for (int vIdx = 0; vIdx < digests.size(); vIdx++) {
                boolean equal = MessageDigest.isEqual(digests.get(vIdx), expected);
                if (equal && matchedSecretIndex < 0) {
                    matchedSecretIndex = sIdx;
                    matchedSignatureIndex = vIdx;
                }
            }
        }

        if (matchedSecretIndex < 0) {
            return VerificationResult.fail(
                    FailureReason.SIGNATURE_MISMATCH,
                    "None of the v1 signatures in " + SIGNATURE_HEADER + " matched the raw payload.",
                    parsed.timestamp()
            );
        }

        ParsedEvent event = tryParseEnvelope(payloadBytes);
        String msg = "Signature valid (t=" + parsed.timestamp()
                + ", matched secret #" + (matchedSecretIndex + 1)
                + ", v1 #" + (matchedSignatureIndex + 1) + ").";
        return VerificationResult.ok(parsed.timestamp(), matchedSecretIndex, matchedSignatureIndex, event, msg);
    }

    /**
     * Verifies the signature AND requires the raw payload to be a valid canonical Paymos event envelope.
     */
    public static VerificationResult verifyAndParseEnvelope(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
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
     * Generates a valid {@code X-Webhook-Signature} header value for offline testing.
     *
     * @param secret signing secret
     * @param rawBody exact UTF-8 payload bytes
     * @param timestampSeconds non-negative Unix timestamp in seconds
     * @return formatted {@code t={unix},v1={64-lower-hex}} header
     */
    public static String generateHeader(String secret, byte[] rawBody, long timestampSeconds) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalArgumentException("Webhook signing secret must be non-empty.");
        }
        if (timestampSeconds < 0) {
            throw new IllegalArgumentException("Timestamp must be non-negative.");
        }
        byte[] payloadBytes = rawBody == null ? new byte[0] : rawBody;
        if (payloadBytes.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        byte[] digest = computeHmac(secret, timestampSeconds, payloadBytes);
        return "t=" + timestampSeconds + ",v1=" + LOWER_HEX.formatHex(digest);
    }

    /**
     * Generates a dual-{@code v1=} rotation header signed with both primary and secondary secrets.
     */
    public static String generateRotatedHeader(
            String primarySecret,
            String secondarySecret,
            byte[] rawBody,
            long timestampSeconds
    ) {
        if (primarySecret == null || primarySecret.isBlank()
                || secondarySecret == null || secondarySecret.isBlank()) {
            throw new IllegalArgumentException("Both primary and secondary secrets must be non-empty.");
        }
        if (timestampSeconds < 0) {
            throw new IllegalArgumentException("Timestamp must be non-negative.");
        }
        byte[] payloadBytes = rawBody == null ? new byte[0] : rawBody;
        if (payloadBytes.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        String first = LOWER_HEX.formatHex(computeHmac(primarySecret, timestampSeconds, payloadBytes));
        String second = LOWER_HEX.formatHex(computeHmac(secondarySecret, timestampSeconds, payloadBytes));
        return "t=" + timestampSeconds + ",v1=" + first + ",v1=" + second;
    }

    private static ParsedEvent tryParseEnvelope(byte[] rawBody) {
        try {
            String text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(rawBody))
                    .toString();
            Map<String, Object> root = MiniJson.parseObject(text);
            String eventId = MiniJson.getString(root, "event_id");
            String eventType = MiniJson.getString(root, "event_type");
            Long version = MiniJson.getLong(root, "version");
            Long occurredAt = MiniJson.getLong(root, "occurred_at");
            Map<String, Object> data = MiniJson.getObject(root, "data");
            if (eventId == null || eventId.isBlank()
                    || eventType == null || eventType.isBlank()
                    || version == null || version < 1 || version > Integer.MAX_VALUE
                    || occurredAt == null || occurredAt < 0
                    || data == null) {
                return null;
            }
            return new ParsedEvent(eventId, eventType, version.intValue(), occurredAt, data);
        } catch (CharacterCodingException | MiniJson.JsonException ex) {
            return null;
        }
    }

    private static boolean isOutsideTolerance(long nowSeconds, long timestampSeconds, long toleranceSeconds) {
        BigInteger diff = BigInteger.valueOf(nowSeconds).subtract(BigInteger.valueOf(timestampSeconds)).abs();
        return diff.compareTo(BigInteger.valueOf(toleranceSeconds)) > 0;
    }

    private static byte[] computeHmac(String secret, long timestampSeconds, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            mac.update((timestampSeconds + ".").getBytes(StandardCharsets.US_ASCII));
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    private static ParsedHeader parseHeader(String header) {
        if (header == null || header.isEmpty() || header.length() > MAX_HEADER_LENGTH) {
            return null;
        }
        for (int i = 0; i < header.length(); i++) {
            char c = header.charAt(i);
            if (c < 0x20 || c >= 0x7F) {
                return null;
            }
        }

        String[] parts = header.split(",", -1);
        if (parts.length > MAX_HEADER_SEGMENTS) {
            return null;
        }

        Long timestamp = null;
        int timestampCount = 0;
        List<byte[]> validDigests = new ArrayList<>();

        for (String rawPart : parts) {
            String trimmed = trimAsciiSpaces(rawPart);
            if (trimmed.isEmpty()) {
                return null;
            }
            int eq = trimmed.indexOf('=');
            if (eq < 1 || eq == trimmed.length() - 1) {
                return null;
            }
            String key = trimmed.substring(0, eq);
            String value = trimmed.substring(eq + 1);
            if (key.indexOf(' ') >= 0 || value.indexOf(' ') >= 0) {
                return null;
            }

            if ("t".equals(key)) {
                timestampCount++;
                if (timestampCount > 1 || !isCanonicalAsciiTimestamp(value)) {
                    return null;
                }
                try {
                    timestamp = Long.parseLong(value);
                } catch (NumberFormatException ex) {
                    return null;
                }
            } else if ("v1".equals(key)) {
                if (validDigests.size() >= MAX_V1_SIGNATURES || !isSixtyFourLowerHex(value)) {
                    return null;
                }
                validDigests.add(LOWER_HEX.parseHex(value));
            } else if (!isFutureVersionKey(key) || !isEvenHex(value)) {
                return null;
            }
        }

        if (timestamp == null || timestampCount != 1 || validDigests.isEmpty()) {
            return null;
        }
        return new ParsedHeader(timestamp, List.copyOf(validDigests));
    }

    private static String trimAsciiSpaces(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && s.charAt(start) == ' ') {
            start++;
        }
        while (end > start && s.charAt(end - 1) == ' ') {
            end--;
        }
        return s.substring(start, end);
    }

    private static boolean isCanonicalAsciiTimestamp(String value) {
        if (value == null || value.isEmpty() || value.length() > 19) {
            return false;
        }
        if (value.length() > 1 && value.charAt(0) == '0') {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isFutureVersionKey(String key) {
        if (key.length() < 2 || key.charAt(0) != 'v' || key.charAt(1) == '0') {
            return false;
        }
        for (int i = 1; i < key.length(); i++) {
            char c = key.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isEvenHex(String value) {
        if (value.length() < 2 || (value.length() & 1) != 0) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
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
