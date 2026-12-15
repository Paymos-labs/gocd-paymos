package io.paymos.gocd;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Self-contained Paymos SDK conformance suite loading {@code /contract.json} and verifying all
 * 20/20 canonical vectors (3 request-signing + 1 dual-v1 webhook + 16 TON webhooks), plus RFC 9457
 * Problem Details shapes.
 */
class ConformanceVectorsTest {

    private static Map<String, Object> contract;
    private static Map<String, Object> vectors;

    @BeforeAll
    static void loadContract() throws IOException {
        try (InputStream in = ConformanceVectorsTest.class.getResourceAsStream("/contract.json")) {
            assertNotNull(in, "src/test/resources/contract.json must be packaged on test classpath");
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            contract = MiniJson.parseObject(json);
            vectors = MiniJson.getObject(contract, "vectors");
            assertNotNull(vectors, "contract.json must contain vectors");
        }
    }

    @Test
    void baseUrlMatchesSingleSharedHost() {
        assertEquals("https://api.paymos.io", MiniJson.getString(contract, "base_url"));
        assertEquals(PaymosClient.API_BASE_URL, MiniJson.getString(contract, "base_url"));
        assertTrue(PaymosClient.USER_AGENT.startsWith(MiniJson.getString(contract, "user_agent_prefix")));
    }

    @Test
    void vector01_postSigning() {
        Map<String, Object> v = MiniJson.getObject(vectors, "post_signing");
        assertNotNull(v);

        String apiKey = MiniJson.getString(v, "api_key");
        String apiSecret = MiniJson.getString(v, "api_secret");
        String ts = MiniJson.getString(v, "timestamp");
        String method = MiniJson.getString(v, "method");
        String path = MiniJson.getString(v, "path");
        String query = MiniJson.getString(v, "query");
        String body = MiniJson.getString(v, "body");

        assertEquals(
                MiniJson.getString(v, "body_sha256"),
                PaymosSigner.bodyHash(body.getBytes(StandardCharsets.UTF_8))
        );

        String canonical = PaymosSigner.stringToSign(ts, method, path, query, body);
        String sig = PaymosSigner.sign(apiSecret, canonical);
        assertEquals("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", sig);
        assertEquals(MiniJson.getString(v, "signature"), sig);

        String auth = PaymosSigner.authorizationHeader(apiKey, apiSecret, ts, method, path, query, body);
        assertEquals(MiniJson.getString(v, "authorization"), auth);
    }

    @Test
    void vector02_postEmptyBodySigning() {
        Map<String, Object> v = MiniJson.getObject(vectors, "post_empty_body_signing");
        assertNotNull(v);

        assertEquals("", PaymosSigner.bodyHash(new byte[0]));
        assertEquals("", PaymosSigner.bodyHash(null));
        assertEquals(MiniJson.getString(v, "body_sha256"), PaymosSigner.bodyHash(new byte[0]));

        String apiKey = MiniJson.getString(v, "api_key");
        String apiSecret = MiniJson.getString(v, "api_secret");
        String ts = MiniJson.getString(v, "timestamp");
        String method = MiniJson.getString(v, "method");
        String path = MiniJson.getString(v, "path");
        String query = MiniJson.getString(v, "query");
        String body = MiniJson.getString(v, "body");

        String canonical = PaymosSigner.stringToSign(ts, method, path, query, body);
        assertTrue(canonical.endsWith("\n"), "Empty-body canonical string must end with trailing newline");

        String sig = PaymosSigner.sign(apiSecret, canonical);
        assertEquals("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", sig);
        assertEquals(MiniJson.getString(v, "signature"), sig);

        String auth = PaymosSigner.authorizationHeader(apiKey, apiSecret, ts, method, path, query, body);
        assertEquals(MiniJson.getString(v, "authorization"), auth);
    }

    @Test
    void vector03_getQuerySigning() {
        Map<String, Object> v = MiniJson.getObject(vectors, "get_query_signing");
        assertNotNull(v);

        Map<String, Object> filters = new LinkedHashMap<>();
        filters.put("status", List.of("paid_over", "paid"));
        filters.put("project_id", "prj/a");
        filters.put("limit", 50);

        String builtQuery = PaymosSigner.buildQuery(filters);
        assertEquals(MiniJson.getString(v, "query"), builtQuery);

        String canonical = PaymosSigner.stringToSign(
                MiniJson.getString(v, "timestamp"),
                MiniJson.getString(v, "method"),
                MiniJson.getString(v, "path"),
                builtQuery,
                MiniJson.getString(v, "body")
        );
        String sig = PaymosSigner.sign(MiniJson.getString(v, "api_secret"), canonical);
        assertEquals("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", sig);
        assertEquals(MiniJson.getString(v, "signature"), sig);
    }

    @Test
    void vector04_webhookDualV1Signature() {
        Map<String, Object> v = MiniJson.getObject(vectors, "webhook");
        assertNotNull(v);

        String secret = MiniJson.getString(v, "secret");
        long ts = MiniJson.getLong(v, "timestamp");
        long now = MiniJson.getLong(v, "now");
        long tol = MiniJson.getLong(v, "tolerance_seconds");
        String rawBody = MiniJson.getString(v, "raw_body");
        String expectedSig = MiniJson.getString(v, "signature");
        String header = MiniJson.getString(v, "header");

        assertEquals("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", expectedSig);
        assertEquals(
                "t=" + ts + ",v1=" + expectedSig,
                WebhookVerifier.generateHeader(secret, rawBody.getBytes(StandardCharsets.UTF_8), ts)
        );

        WebhookVerifier.VerificationResult result = WebhookVerifier.verifyAndParseEnvelope(
                List.of(secret),
                header,
                rawBody.getBytes(StandardCharsets.UTF_8),
                now,
                tol
        );
        assertTrue(result.valid(), () -> "Expected valid dual-v1 webhook: " + result.message());
        assertEquals(ts, result.timestamp());
        assertEquals(0, result.matchedSecretIndex());
        assertEquals(1, result.matchedSignatureIndex());
        assertNotNull(result.event());
        assertEquals("evt_123", result.event().eventId());
        assertEquals("invoice.paid", result.event().eventType());
        assertEquals(1, result.event().version());
        assertEquals("inv_123", MiniJson.getPath(result.event().data(), "invoice_id"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void vectors05to20_allSixteenTonWebhooks() {
        Map<String, Object> tonBlock = MiniJson.getObject(vectors, "ton_webhooks");
        assertNotNull(tonBlock);
        String secret = MiniJson.getString(tonBlock, "secret");
        long now = MiniJson.getLong(tonBlock, "now");
        List<Object> tonVectors = MiniJson.getArray(tonBlock, "vectors");
        assertNotNull(tonVectors);
        assertEquals(16, tonVectors.size(), "Expected all 16 TON webhook vectors (vectors 5..20)");

        for (Object item : tonVectors) {
            Map<String, Object> vec = (Map<String, Object>) item;
            String name = MiniJson.getString(vec, "name");
            String header = MiniJson.getString(vec, "header");
            String rawBody = MiniJson.getString(vec, "raw_body");

            WebhookVerifier.VerificationResult result = WebhookVerifier.verifyAndParseEnvelope(
                    List.of(secret),
                    header,
                    rawBody.getBytes(StandardCharsets.UTF_8),
                    now,
                    300L
            );

            assertTrue(result.valid(), () -> "TON vector '" + name + "' failed: " + result.message());
            assertNotNull(result.event(), () -> "TON vector '" + name + "' missing parsed event");
            assertEquals(MiniJson.getString(vec, "event_id"), result.event().eventId(), name);
            assertEquals(MiniJson.getString(vec, "event_type"), result.event().eventType(), name);
            assertEquals(MiniJson.getLong(vec, "version").intValue(), result.event().version(), name);
            assertEquals(now, result.event().occurredAt(), name);

            List<Object> expectations = MiniJson.getArray(vec, "expect");
            assertNotNull(expectations, name);
            for (Object expObj : expectations) {
                Map<String, Object> exp = (Map<String, Object>) expObj;
                List<Object> rawPath = MiniJson.getArray(exp, "path");
                String[] path = rawPath.stream().map(String::valueOf).toArray(String[]::new);
                Object expectedVal = exp.get("value");
                Object actualVal = MiniJson.getPath(result.event().data(), path);
                assertEquals(expectedVal, actualVal, () -> name + " mismatch at " + String.join(".", path));
            }
        }
    }

    @Test
    void problemDetailsFlatAndMultiShapes() {
        Map<String, Object> pd = MiniJson.getObject(vectors, "problem_details");
        assertNotNull(pd);

        PaymosClient.ProblemDetails flat = PaymosClient.parseProblemDetails(409, MiniJson.getObject(pd, "flat"));
        assertNotNull(flat);
        assertEquals(409, flat.status());
        assertEquals("conflict", flat.code());
        assertEquals("client_request_id", flat.field());
        assertTrue(flat.errors().isEmpty());

        PaymosClient.ProblemDetails multi = PaymosClient.parseProblemDetails(400, MiniJson.getObject(pd, "multi"));
        assertNotNull(multi);
        assertEquals(400, multi.status());
        assertEquals("validation_failed", multi.code());
        assertEquals(1, multi.errors().size());
        assertEquals("field_required", multi.errors().get(0).code());
        assertEquals("address", multi.errors().get(0).field());
    }
}
