package io.paymos.gocd;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class PaymosSignerAndSecurityTest {

    @Test
    void classifiesAllCanonicalApiKeyPrefixesAndRejectsWidgetOrInvalidKeys() {
        PaymosSecurity.KeyMetadata livePay = PaymosSecurity.classifyApiKey("pk_live_abc123456789");
        assertEquals(PaymosSecurity.KeyRole.PAYMENT, livePay.role());
        assertEquals(PaymosSecurity.KeyEnvironment.LIVE, livePay.environment());
        assertEquals("pk_live_...6789", livePay.maskedKey());

        PaymosSecurity.KeyMetadata testPay = PaymosSecurity.classifyApiKey("pk_test_abc123");
        assertEquals(PaymosSecurity.KeyRole.PAYMENT, testPay.role());
        assertEquals(PaymosSecurity.KeyEnvironment.SANDBOX, testPay.environment());

        PaymosSecurity.KeyMetadata livePayout = PaymosSecurity.classifyApiKey("rk_live_payout01");
        assertEquals(PaymosSecurity.KeyRole.PAYOUT, livePayout.role());
        assertEquals(PaymosSecurity.KeyEnvironment.LIVE, livePayout.environment());

        PaymosSecurity.KeyMetadata testPayout = PaymosSecurity.classifyApiKey("rk_test_payout01");
        assertEquals(PaymosSecurity.KeyRole.PAYOUT, testPayout.role());
        assertEquals(PaymosSecurity.KeyEnvironment.SANDBOX, testPayout.environment());

        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("wgt_public_123"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("pk_test_"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("pk_live_with space"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("pk_test_ctrl\nchar"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("pk_test_colon:bad"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("pk_test_кириллица"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("pk_live_bang!bad"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("rk_test_slash/bad"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("unknown_prefix_123"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey(""));
    }

    @Test
    void redactsSecretsAndAuthorizationHeaders() {
        String raw = "Authorization: HMAC-SHA256 pk_test_1:abcDEF123= lower=hmac-sha256 pk_test_2:xyz== "
                + "secret=my_super_secret token=sk_test_abcdef12345 whsec_99887766";
        String scrubbed = PaymosSecurity.redactSecrets(raw, "my_super_secret");
        assertFalse(scrubbed.contains("my_super_secret"));
        assertFalse(scrubbed.contains("abcDEF123="));
        assertFalse(scrubbed.contains("xyz=="));
        assertFalse(scrubbed.contains("sk_test_abcdef12345"));
        assertFalse(scrubbed.contains("whsec_99887766"));
        assertTrue(scrubbed.contains("HMAC-SHA256 [REDACTED]"));

        // Also scrubs JSON-escaped secrets containing quotes and backslashes
        String trickySecret = "s\"ec\\ret_42";
        String jsonPayload = "{\"detail\":" + MiniJson.stringify("bad " + trickySecret) + "}";
        String scrubbedJson = PaymosSecurity.redactSecrets(jsonPayload, trickySecret);
        assertFalse(scrubbedJson.contains("s\\\"ec\\\\ret_42"));
        assertFalse(scrubbedJson.contains(trickySecret));
    }

    @Test
    void validatesCheckoutUrlsStrictly() {
        URI checkout = PaymosSecurity.validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_123");
        assertEquals("checkout.paymos.io", checkout.getHost());

        URI shortPay = PaymosSecurity.validateCheckoutUrl("https://pay.paymos.io/i/inv_123");
        assertEquals("pay.paymos.io", shortPay.getHost());

        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("http://checkout.paymos.io/invoice/inv_1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://paymos.io.evil.example/invoice/inv_1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://-bad.paymos.io/invoice/inv_1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://bad-.paymos.io/invoice/inv_1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_\u00e9"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://user:pass@checkout.paymos.io/invoice/inv_1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://checkout.paymos.io:8443/invoice/inv_1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://checkout.paymos.io/"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://checkout.paymos.io/invoice/../admin"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://checkout.paymos.io/invoice/%2e%2e/admin"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl("https://checkout.paymos.io/invoice/%252e/admin"));
    }

    @Test
    void signerValidatesInputsAndEncodesRfc3986() {
        assertEquals("prj%2Fa%20b-._~", PaymosSigner.encodePathSegment("prj/a b-._~"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment(null));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("   "));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("."));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment(".."));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("bad\u0007ctrl"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("bad\u007fdel"));

        Map<String, Object> params = new LinkedHashMap<>();
        params.put("z", "1");
        params.put("a", List.of("beta", "alpha"));
        params.put("skipNull", null);
        params.put("skipEmpty", "");
        assertEquals("?a=alpha&a=beta&z=1", PaymosSigner.buildQuery(params));
        assertEquals("", PaymosSigner.buildQuery(Map.of()));

        Map<String, Object> nullKeyMap = new LinkedHashMap<>();
        nullKeyMap.put(null, "1");
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(nullKeyMap));
        Map<String, Object> blankKeyMap = new LinkedHashMap<>();
        blankKeyMap.put("  ", "1");
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(blankKeyMap));

        // Strict timestamp, path, and query validation in stringToSign
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000\n", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("not-a-ts", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("-1700000000", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("12345678901234567890", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/time?a=1", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/time#frag", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1//time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/../time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/.", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/time", "a=1", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/time", "?a=1#frag", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/time", "?a=1 2", ""));
    }
}
