package io.paymos.gocd;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class WebhookVerifierTest {

    private static final String SAMPLE_BODY =
            "{\"event_id\":\"evt_rot_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\"}}";

    @Test
    void supportsDualV1AndMultiSecretRotationAndForwardVersionKey() {
        byte[] body = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String rotated = WebhookVerifier.generateRotatedHeader("whsec_old", "whsec_new", body, 1700000000L);

        WebhookVerifier.VerificationResult resOld = WebhookVerifier.verifyAndParseEnvelope(
                List.of("whsec_old"), rotated, body, 1700000050L, 300L);
        assertTrue(resOld.valid());
        assertEquals(0, resOld.matchedSignatureIndex());

        WebhookVerifier.VerificationResult resNew = WebhookVerifier.verifyAndParseEnvelope(
                List.of("whsec_unused", "whsec_new"), rotated, body, 1700000050L, 300L);
        assertTrue(resNew.valid());
        assertEquals(1, resNew.matchedSecretIndex());
        assertEquals(1, resNew.matchedSignatureIndex());

        // Forward-compatible v2= entry alongside valid v1=
        String withV2 = rotated + ",v2=deadbeef";
        assertTrue(WebhookVerifier.verify("whsec_new", withV2, body, 1700000000L, 300L).valid());
    }

    @Test
    void enforcesReplayToleranceBoundsAndOverflowSafety() {
        byte[] body = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String header = WebhookVerifier.generateHeader("whsec_secret", body, 1700000000L);

        // Exact boundary allowed
        assertTrue(WebhookVerifier.verify("whsec_secret", header, body, 1700000300L, 300L).valid());
        assertTrue(WebhookVerifier.verify("whsec_secret", header, body, 1699999700L, 300L).valid());

        // Expired past tolerance rejected
        WebhookVerifier.VerificationResult expired = WebhookVerifier.verify("whsec_secret", header, body, 1700000301L, 300L);
        assertFalse(expired.valid());
        assertEquals(WebhookVerifier.FailureReason.TIMESTAMP_SKEW, expired.reason());

        // Future outside tolerance rejected
        WebhookVerifier.VerificationResult future = WebhookVerifier.verify("whsec_secret", header, body, 1699999699L, 300L);
        assertFalse(future.valid());
        assertEquals(WebhookVerifier.FailureReason.TIMESTAMP_SKEW, future.reason());

        // Overflow-safe check with Long.MIN_VALUE
        WebhookVerifier.VerificationResult overflow = WebhookVerifier.verify("whsec_secret", header, body, Long.MIN_VALUE, 300L);
        assertFalse(overflow.valid());
        assertEquals(WebhookVerifier.FailureReason.TIMESTAMP_SKEW, overflow.reason());
    }

    @Test
    void rejectsMalformedHeadersUppercaseHexTamperedBodyAndNeverEchoesSecrets() {
        byte[] body = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String secret = "whsec_ultra_sensitive_secret_98765";
        String validHeader = WebhookVerifier.generateHeader(secret, body, 1700000000L);

        // Uppercase v1 hex rejected
        String upperHeader = validHeader.replace("v1=", "V1=").toUpperCase();
        assertEquals(
                WebhookVerifier.FailureReason.MALFORMED_HEADER,
                WebhookVerifier.verify(secret, upperHeader, body, 1700000000L, 300L).reason()
        );
        String upperHexOnly = validHeader.substring(0, validHeader.indexOf("v1=") + 3)
                + validHeader.substring(validHeader.indexOf("v1=") + 3).toUpperCase();
        assertEquals(
                WebhookVerifier.FailureReason.MALFORMED_HEADER,
                WebhookVerifier.verify(secret, upperHexOnly, body, 1700000000L, 300L).reason()
        );

        // Duplicate t= rejected
        assertEquals(
                WebhookVerifier.FailureReason.MALFORMED_HEADER,
                WebhookVerifier.verify(secret, validHeader + ",t=1700000000", body, 1700000000L, 300L).reason()
        );

        // Leading zero timestamp rejected
        assertEquals(
                WebhookVerifier.FailureReason.MALFORMED_HEADER,
                WebhookVerifier.verify(secret, validHeader.replace("t=", "t=0"), body, 1700000000L, 300L).reason()
        );

        // Unknown header key rejected
        assertEquals(
                WebhookVerifier.FailureReason.MALFORMED_HEADER,
                WebhookVerifier.verify(secret, validHeader + ",foo=bar", body, 1700000000L, 300L).reason()
        );

        // Tampered body -> mismatch and never echoes secret
        WebhookVerifier.VerificationResult mismatch = WebhookVerifier.verify(
                secret, validHeader, (SAMPLE_BODY + " ").getBytes(StandardCharsets.UTF_8), 1700000000L, 300L);
        assertFalse(mismatch.valid());
        assertEquals(WebhookVerifier.FailureReason.SIGNATURE_MISMATCH, mismatch.reason());
        assertFalse(mismatch.message().contains(secret));

        // Empty secret rejected
        assertEquals(
                WebhookVerifier.FailureReason.EMPTY_SECRET,
                WebhookVerifier.verify("", validHeader, body, 1700000000L, 300L).reason()
        );

        // Oversized payload rejected
        byte[] huge = new byte[WebhookVerifier.MAX_PAYLOAD_BYTES + 1];
        assertEquals(
                WebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE,
                WebhookVerifier.verify(secret, validHeader, huge, 1700000000L, 300L).reason()
        );

        // Valid signature over non-envelope JSON rejected by verifyAndParseEnvelope
        byte[] nonEnvelope = "{\"hello\":\"world\"}".getBytes(StandardCharsets.UTF_8);
        String nonEnvHeader = WebhookVerifier.generateHeader(secret, nonEnvelope, 1700000000L);
        WebhookVerifier.VerificationResult badEnv = WebhookVerifier.verifyAndParseEnvelope(
                List.of(secret), nonEnvHeader, nonEnvelope, 1700000000L, 300L);
        assertFalse(badEnv.valid());
        assertEquals(WebhookVerifier.FailureReason.INVALID_ENVELOPE, badEnv.reason());

        // More than MAX_SECRETS returns TOO_MANY_SECRETS
        List<String> tooMany = new ArrayList<>();
        for (int i = 0; i < 17; i++) {
            tooMany.add("whsec_" + i);
        }
        WebhookVerifier.VerificationResult tooManyRes = WebhookVerifier.verify(
                tooMany, validHeader, body, 1700000000L, 300L);
        assertFalse(tooManyRes.valid());
        assertEquals(WebhookVerifier.FailureReason.TOO_MANY_SECRETS, tooManyRes.reason());

        // Malformed UTF-8 payload bytes rejected strictly during envelope decode
        byte[] invalidUtf8 = new byte[] {'{', '"', 'a', '"', ':', '"', (byte) 0xFF, (byte) 0xFE, '"', '}'};
        String badUtf8Header = WebhookVerifier.generateHeader(secret, invalidUtf8, 1700000000L);
        WebhookVerifier.VerificationResult badUtf8Res = WebhookVerifier.verifyAndParseEnvelope(
                List.of(secret), badUtf8Header, invalidUtf8, 1700000000L, 300L);
        assertFalse(badUtf8Res.valid());
        assertEquals(WebhookVerifier.FailureReason.INVALID_ENVELOPE, badUtf8Res.reason());
    }
}
