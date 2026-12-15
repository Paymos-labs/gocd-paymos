package io.paymos.gocd;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.thoughtworks.go.plugin.api.GoApplicationAccessor;
import com.thoughtworks.go.plugin.api.GoPlugin;
import com.thoughtworks.go.plugin.api.GoPluginIdentifier;
import com.thoughtworks.go.plugin.api.annotation.Extension;
import com.thoughtworks.go.plugin.api.exceptions.UnhandledRequestTypeException;
import com.thoughtworks.go.plugin.api.request.DefaultGoPluginApiRequest;
import com.thoughtworks.go.plugin.api.request.GoApiRequest;
import com.thoughtworks.go.plugin.api.response.DefaultGoApiResponse;
import com.thoughtworks.go.plugin.api.response.GoApiResponse;
import com.thoughtworks.go.plugin.api.response.GoPluginApiResponse;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

class PaymosNotificationPluginTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(1700000000L), ZoneOffset.UTC);

    private HttpServer server;
    private String baseUrl;
    private final List<String> pathsHit = new CopyOnWriteArrayList<>();

    @BeforeEach
    void startServer() throws IOException {
        pathsHit.clear();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    private PaymosNotificationPlugin newPluginAgainstLoopback() {
        return new PaymosNotificationPlugin(settings -> new PaymosClient(
                settings.apiKey(),
                settings.apiSecret(),
                baseUrl,
                FIXED_CLOCK,
                0,
                Duration.ZERO,
                Duration.ofSeconds(5),
                PaymosClient.DEFAULT_MAX_RESPONSE_BYTES
        ));
    }

    private static DefaultGoPluginApiRequest request(String name, String body) {
        DefaultGoPluginApiRequest req = new DefaultGoPluginApiRequest("notification", "4.0", name);
        req.setRequestBody(body);
        return req;
    }

    private static void sendJson(HttpExchange ex, int code, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(code, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }

    private static String stageStatusJson(String state, String result) {
        return "{\"pipeline\":{\"name\":\"checkout-service\",\"counter\":\"12\",\"label\":\"12\",\"group\":\"payments\","
                + "\"stage\":{\"name\":\"verify\",\"counter\":\"1\",\"approval-type\":\"success\",\"approved-by\":\"changes\","
                + "\"previous-stage-name\":\"build\",\"previous-stage-counter\":1,"
                + "\"state\":\"" + state + "\",\"result\":\"" + result + "\"}}}";
    }

    @Test
    void pluginDescriptorAnnotationIdentifierAndPluginXmlAreValid() throws Exception {
        assertTrue(PaymosNotificationPlugin.class.isAnnotationPresent(Extension.class));
        GoPlugin defaultInstance = new PaymosNotificationPlugin();
        GoPluginIdentifier id = defaultInstance.pluginIdentifier();
        assertEquals("notification", id.getExtension());
        assertEquals(List.of("4.0"), id.getSupportedExtensionVersions());

        try (InputStream xmlStream = PaymosNotificationPlugin.class.getResourceAsStream("/plugin.xml")) {
            assertNotNull(xmlStream, "plugin.xml must be present at classpath root");
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            Document doc = factory.newDocumentBuilder().parse(xmlStream);
            assertEquals("go-plugin", doc.getDocumentElement().getTagName());
            assertEquals(PaymosNotificationPlugin.PLUGIN_ID, doc.getDocumentElement().getAttribute("id"));
            assertEquals("1", doc.getDocumentElement().getAttribute("version"));
            assertEquals("Paymos Labs", doc.getElementsByTagName("name").item(1).getTextContent());
            assertEquals("https://paymos.io", doc.getElementsByTagName("url").item(0).getTextContent());
            assertEquals("24.1.0", doc.getElementsByTagName("target-go-version").item(0).getTextContent());
        }
    }

    @Test
    void handlesGetConfigurationGetViewAndNotificationsInterestedIn() throws Exception {
        PaymosNotificationPlugin plugin = new PaymosNotificationPlugin();

        GoPluginApiResponse configResp = plugin.handle(request("go.plugin-settings.get-configuration", null));
        assertEquals(200, configResp.responseCode());
        Map<String, Object> config = MiniJson.parseObject(configResp.responseBody());
        assertEquals(Boolean.FALSE, MiniJson.getBoolean(MiniJson.getObject(config, "api_key"), "secure"));
        assertEquals(Boolean.TRUE, MiniJson.getBoolean(MiniJson.getObject(config, "api_secret"), "secure"));
        assertEquals(Boolean.FALSE, MiniJson.getBoolean(MiniJson.getObject(config, "project_id"), "secure"));
        assertEquals(Boolean.FALSE, MiniJson.getBoolean(MiniJson.getObject(config, "sandbox_smoke_on_pass"), "secure"));
        assertEquals(Boolean.FALSE, MiniJson.getBoolean(MiniJson.getObject(config, "notify_on_stage_pass"), "secure"));
        assertEquals(Boolean.FALSE, MiniJson.getBoolean(MiniJson.getObject(config, "check_connectivity"), "secure"));

        GoPluginApiResponse viewResp = plugin.handle(request("go.plugin-settings.get-view", null));
        assertEquals(200, viewResp.responseCode());
        String template = MiniJson.getString(MiniJson.parseObject(viewResp.responseBody()), "template");
        assertNotNull(template);
        assertTrue(template.contains("ng-model=\"api_key\""));
        assertTrue(template.contains("type=\"password\""));
        assertTrue(template.contains("ng-model=\"api_secret\""));
        assertTrue(template.contains("ng-model=\"project_id\""));
        assertTrue(template.contains("ng-model=\"notify_on_stage_pass\""));
        assertTrue(template.contains("ng-model=\"check_connectivity\""));
        assertTrue(template.contains("ng-model=\"sandbox_smoke_on_pass\""));
        assertTrue(template.contains("GOINPUTNAME[api_secret].$error.server"));
        assertFalse(template.contains("name=\"GOINPUTNAME["), "name=\"GOINPUTNAME[...]\" must be absent for GoCD AngularJS");
        assertTrue(template.contains("ng-init=\"notify_on_stage_pass = notify_on_stage_pass || 'true'\""));
        assertTrue(template.contains("ng-init=\"check_connectivity = check_connectivity || 'true'\""));
        assertTrue(template.contains("ng-init=\"sandbox_smoke_on_pass = sandbox_smoke_on_pass || 'false'\""));

        GoPluginApiResponse interestResp = plugin.handle(request("notifications-interested-in", null));
        assertEquals(200, interestResp.responseCode());
        Map<String, Object> interest = MiniJson.parseObject(interestResp.responseBody());
        assertEquals(List.of("stage-status"), MiniJson.getArray(interest, "notifications"));
    }

    @Test
    void validatesConfigurationStrictlyWithoutLeakingSecrets() throws Exception {
        PaymosNotificationPlugin plugin = new PaymosNotificationPlugin();

        // 1. Valid Sandbox Payment with smoke enabled
        String validSandbox = "{\"plugin-settings\":{"
                + "\"api_key\":{\"value\":\"pk_test_12345678\"},"
                + "\"api_secret\":{\"value\":\"sk_test_supersecret\"},"
                + "\"project_id\":{\"value\":\"prj_demo_01\"},"
                + "\"notify_on_stage_pass\":{\"value\":\"true\"},"
                + "\"check_connectivity\":{\"value\":\"true\"},"
                + "\"sandbox_smoke_on_pass\":{\"value\":\"true\"}}}";
        GoPluginApiResponse ok1 = plugin.handle(request("go.plugin-settings.validate-configuration", validSandbox));
        assertEquals(200, ok1.responseCode());
        assertEquals(List.of(), MiniJson.parseArray(ok1.responseBody()));

        // 2. Valid Live Payment with smoke disabled
        String validLive = "{\"plugin-settings\":{"
                + "\"api_key\":{\"value\":\"pk_live_12345678\"},"
                + "\"api_secret\":{\"value\":\"sk_live_supersecret\"},"
                + "\"sandbox_smoke_on_pass\":{\"value\":\"false\"}}}";
        GoPluginApiResponse ok2 = plugin.handle(request("go.plugin-settings.validate-configuration", validLive));
        assertEquals(List.of(), MiniJson.parseArray(ok2.responseBody()));

        // 3. Valid Payout key
        String validPayout = "{\"plugin-settings\":{"
                + "\"api_key\":{\"value\":\"rk_live_payout01\"},"
                + "\"api_secret\":{\"value\":\"rs_live_supersecret\"}}}";
        GoPluginApiResponse ok3 = plugin.handle(request("go.plugin-settings.validate-configuration", validPayout));
        assertEquals(List.of(), MiniJson.parseArray(ok3.responseBody()));

        // 4. Rejects Live key when sandbox_smoke_on_pass is true, invalid boolean, missing secret
        String invalid = "{\"plugin-settings\":{"
                + "\"api_key\":{\"value\":\"pk_live_12345678\"},"
                + "\"api_secret\":{\"value\":\"\"},"
                + "\"project_id\":{\"value\":\"bad/project\"},"
                + "\"notify_on_stage_pass\":{\"value\":\"yes\"},"
                + "\"sandbox_smoke_on_pass\":{\"value\":\"true\"}}}";
        GoPluginApiResponse bad1 = plugin.handle(request("go.plugin-settings.validate-configuration", invalid));
        List<Object> errs1 = MiniJson.parseArray(bad1.responseBody());
        assertTrue(errs1.size() >= 4, "Expected errors for secret, project_id, boolean, and sandbox live guard: " + bad1.responseBody());
        assertFalse(bad1.responseBody().contains("pk_live_12345678"));

        // 5. Rejects widget key & control char secret without echoing secret
        String secretWithCtrl = "sk_test_DO_NOT_ECHO_ME\\u0007";
        String badSecretPayload = "{\"plugin-settings\":{"
                + "\"api_key\":{\"value\":\"wgt_public_999\"},"
                + "\"api_secret\":{\"value\":\"" + secretWithCtrl + "\"}}}";
        GoPluginApiResponse bad2 = plugin.handle(request("go.plugin-settings.validate-configuration", badSecretPayload));
        assertFalse(MiniJson.parseArray(bad2.responseBody()).isEmpty());
        assertFalse(bad2.responseBody().contains("DO_NOT_ECHO_ME"));
        assertFalse(bad2.responseBody().contains("wgt_public_999"));

        // 6. LOW-2: whitespace-only secret produces a single api_secret error (no duplicates)
        String blankSecretWithKey = "{\"plugin-settings\":{"
                + "\"api_key\":{\"value\":\"pk_test_12345678\"},"
                + "\"api_secret\":{\"value\":\"   \"}}}";
        List<Object> blankErrs1 = MiniJson.parseArray(
                plugin.handle(request("go.plugin-settings.validate-configuration", blankSecretWithKey)).responseBody());
        assertEquals(1, blankErrs1.size());

        String blankSecretNoKey = "{\"plugin-settings\":{"
                + "\"api_key\":{\"value\":\"\"},"
                + "\"api_secret\":{\"value\":\"   \"}}}";
        GoPluginApiResponse blankResp2 = plugin.handle(
                request("go.plugin-settings.validate-configuration", blankSecretNoKey));
        List<Object> blankErrs2 = MiniJson.parseArray(blankResp2.responseBody());
        assertEquals(2, blankErrs2.size());
        assertTrue(blankResp2.responseBody().contains("API secret must not be blank."));

        // 7. MEDIUM-1: rejects colon and non-ASCII API keys
        String badCharsKey = "{\"plugin-settings\":{"
                + "\"api_key\":{\"value\":\"pk_test_foo:bar\"},"
                + "\"api_secret\":{\"value\":\"sk_test_valid\"}}}";
        GoPluginApiResponse badColonResp = plugin.handle(
                request("go.plugin-settings.validate-configuration", badCharsKey));
        assertFalse(MiniJson.parseArray(badColonResp.responseBody()).isEmpty());
        assertFalse(badColonResp.responseBody().contains("pk_test_foo:bar"));

        // 8. Malformed JSON validation payload handled cleanly
        GoPluginApiResponse badJson = plugin.handle(request("go.plugin-settings.validate-configuration", "{broken"));
        assertEquals(200, badJson.responseCode());
        assertFalse(MiniJson.parseArray(badJson.responseBody()).isEmpty());
    }

    @Test
    void handlesStageStatusConnectivityAndSandboxSmokeEndToEnd() throws Exception {
        server.createContext("/v1/time", ex -> {
            pathsHit.add(ex.getRequestMethod() + " " + ex.getRequestURI().getRawPath());
            ex.getRequestBody().readAllBytes();
            sendJson(ex, 200, "{\"server_time\":1700000001}");
        });
        server.createContext("/v1/invoices", ex -> {
            String path = ex.getRequestURI().getRawPath();
            pathsHit.add(ex.getRequestMethod() + " " + path);
            ex.getRequestBody().readAllBytes();
            if ("POST".equals(ex.getRequestMethod()) && "/v1/invoices".equals(path)) {
                sendJson(ex, 201, "{\"invoice_id\":\"inv_smoke_99\",\"status\":\"awaiting_client\",\"payment_url\":\"https://checkout.paymos.io/invoice/inv_smoke_99\"}");
            } else if ("POST".equals(ex.getRequestMethod()) && "/v1/invoices/inv_smoke_99/cancel".equals(path)) {
                sendJson(ex, 200, "{\"status\":\"cancelled\"}");
            } else {
                sendJson(ex, 404, "{}");
            }
        });
        server.start();

        PaymosNotificationPlugin plugin = newPluginAgainstLoopback();
        String secret = "sk_test_never_reveal_999";

        // Update settings via plugin-settings-changed
        GoPluginApiResponse changed = plugin.handle(request(
                "go.plugin-settings.plugin-settings-changed",
                "{\"api_key\":\"pk_test_abcdefgh1234\",\"api_secret\":\"" + secret + "\","
                        + "\"project_id\":\"prj_smoke_1\",\"notify_on_stage_pass\":\"true\","
                        + "\"check_connectivity\":\"true\",\"sandbox_smoke_on_pass\":\"true\"}"
        ));
        assertEquals(200, changed.responseCode());

        // Building stage ignored (no HTTP calls)
        GoPluginApiResponse buildingResp = plugin.handle(request("stage-status", stageStatusJson("Building", "Unknown")));
        assertEquals(200, buildingResp.responseCode());
        assertEquals("success", MiniJson.getString(MiniJson.parseObject(buildingResp.responseBody()), "status"));
        assertTrue(pathsHit.isEmpty());

        // Passed stage runs GET /v1/time + POST /v1/invoices + POST /v1/invoices/inv_smoke_99/cancel
        GoPluginApiResponse passedResp = plugin.handle(request("stage-status", stageStatusJson("Passed", "Passed")));
        assertEquals(200, passedResp.responseCode());
        Map<String, Object> body = MiniJson.parseObject(passedResp.responseBody());
        assertEquals("success", MiniJson.getString(body, "status"));
        assertEquals(
                List.of("GET /v1/time", "POST /v1/invoices", "POST /v1/invoices/inv_smoke_99/cancel"),
                pathsHit
        );
        assertFalse(passedResp.responseBody().contains(secret));
        assertTrue(passedResp.responseBody().contains("inv_smoke_99"));
        assertTrue(passedResp.responseBody().contains("server_time=1700000001"));
    }

    @Test
    void loadsSettingsFromGoApplicationAccessorAndRedactsApiFailures() throws Exception {
        String secret = "sk_test_accessor_secret_777";
        AtomicInteger accessorCalls = new AtomicInteger();

        server.createContext("/v1/time", ex -> {
            ex.getRequestBody().readAllBytes();
            sendJson(ex, 401, "{\"title\":\"Unauthorized\",\"status\":401,\"code\":\"unauthorized\",\"detail\":\"Invalid signature for " + secret + "\"}");
        });
        server.start();

        PaymosNotificationPlugin plugin = newPluginAgainstLoopback();
        plugin.initializeGoApplicationAccessor(new GoApplicationAccessor() {
            @Override
            public GoApiResponse submit(GoApiRequest request) {
                accessorCalls.incrementAndGet();
                assertEquals("go.processor.plugin-settings.get", request.api());
                assertEquals("1.0", request.apiVersion());
                assertTrue(request.requestBody().contains(PaymosNotificationPlugin.PLUGIN_ID));
                DefaultGoApiResponse resp = new DefaultGoApiResponse(200);
                resp.setResponseBody("{\"api_key\":\"pk_test_12345678\",\"api_secret\":\"" + secret + "\",\"check_connectivity\":\"true\"}");
                return resp;
            }
        });

        GoPluginApiResponse resp = plugin.handle(request("stage-status", stageStatusJson("Passed", "Passed")));
        assertEquals(200, resp.responseCode());
        assertEquals(1, accessorCalls.get());
        Map<String, Object> parsed = MiniJson.parseObject(resp.responseBody());
        assertEquals("failure", MiniJson.getString(parsed, "status"));
        assertTrue(resp.responseBody().contains("HTTP 401"));
        assertTrue(resp.responseBody().contains("code=unauthorized"));
        assertFalse(resp.responseBody().contains(secret));
    }

    @Test
    void rejectsLiveKeySmokeGuardMalformedPayloadsAndUnknownRequests() throws Exception {
        server.createContext("/v1/time", ex -> {
            pathsHit.add("GET /v1/time");
            ex.getRequestBody().readAllBytes();
            sendJson(ex, 200, "{\"server_time\":1700000000}");
        });
        server.start();

        PaymosNotificationPlugin plugin = newPluginAgainstLoopback();

        // Bypass UI validation with pk_live_* + sandbox_smoke_on_pass=true -> runtime guard refuses!
        plugin.handle(request(
                "go.plugin-settings.plugin-settings-changed",
                "{\"api_key\":\"pk_live_12345678\",\"api_secret\":\"sk_live_secret\","
                        + "\"project_id\":\"prj_1\",\"check_connectivity\":\"false\",\"sandbox_smoke_on_pass\":\"true\"}"
        ));
        GoPluginApiResponse guardResp = plugin.handle(request("stage-status", stageStatusJson("Passed", "Passed")));
        assertEquals("failure", MiniJson.getString(MiniJson.parseObject(guardResp.responseBody()), "status"));
        assertTrue(pathsHit.isEmpty());

        // Malformed stage-status JSON
        GoPluginApiResponse malformed = plugin.handle(request("stage-status", "{not-json"));
        assertEquals(200, malformed.responseCode());
        assertEquals("failure", MiniJson.getString(MiniJson.parseObject(malformed.responseBody()), "status"));

        // Malformed plugin-settings-changed returns 400
        GoPluginApiResponse badChanged = plugin.handle(request("go.plugin-settings.plugin-settings-changed", "{bad"));
        assertEquals(400, badChanged.responseCode());

        // Unknown request throws UnhandledRequestTypeException
        assertThrows(
                UnhandledRequestTypeException.class,
                () -> plugin.handle(request("unknown-request-type", "{}"))
        );
    }

    @Test
    void ignoresInProgressStagesWhenNotifyOnPassIsFalseAndRunsOnCompletedStages() throws Exception {
        server.createContext("/v1/time", ex -> {
            pathsHit.add("GET /v1/time");
            ex.getRequestBody().readAllBytes();
            sendJson(ex, 200, "{\"server_time\":1700000000}");
        });
        server.start();

        PaymosNotificationPlugin plugin = newPluginAgainstLoopback();
        plugin.handle(request(
                "go.plugin-settings.plugin-settings-changed",
                "{\"api_key\":\"pk_test_12345678\",\"api_secret\":\"sk_test_secret\","
                        + "\"notify_on_stage_pass\":\"false\",\"check_connectivity\":\"true\"}"
        ));

        // MEDIUM-2: Building and Failing in-progress stages are ignored even with notify_on_stage_pass=false
        GoPluginApiResponse building = plugin.handle(request("stage-status", stageStatusJson("Building", "Unknown")));
        assertEquals("success", MiniJson.getString(MiniJson.parseObject(building.responseBody()), "status"));
        GoPluginApiResponse failing = plugin.handle(request("stage-status", stageStatusJson("Failing", "Failed")));
        assertEquals("success", MiniJson.getString(MiniJson.parseObject(failing.responseBody()), "status"));
        assertTrue(pathsHit.isEmpty());

        // Completed stages (Failed, Cancelled, Passed) execute GET /v1/time
        assertEquals("success", MiniJson.getString(MiniJson.parseObject(
                plugin.handle(request("stage-status", stageStatusJson("Failed", "Failed"))).responseBody()), "status"));
        assertEquals("success", MiniJson.getString(MiniJson.parseObject(
                plugin.handle(request("stage-status", stageStatusJson("Cancelled", "Cancelled"))).responseBody()), "status"));
        assertEquals("success", MiniJson.getString(MiniJson.parseObject(
                plugin.handle(request("stage-status", stageStatusJson("Passed", "Passed"))).responseBody()), "status"));
        assertEquals(3, pathsHit.size());
    }

    @Test
    void concurrentSettingsChangedWinsOverInFlightAccessorGet() throws Exception {
        List<String> authHeaders = new CopyOnWriteArrayList<>();
        server.createContext("/v1/time", ex -> {
            authHeaders.add(ex.getRequestHeaders().getFirst("Authorization"));
            ex.getRequestBody().readAllBytes();
            sendJson(ex, 200, "{\"server_time\":1700000000}");
        });
        server.start();

        CountDownLatch enteredGet = new CountDownLatch(1);
        CountDownLatch allowGetReturn = new CountDownLatch(1);

        PaymosNotificationPlugin plugin = newPluginAgainstLoopback();
        plugin.initializeGoApplicationAccessor(new GoApplicationAccessor() {
            @Override
            public GoApiResponse submit(GoApiRequest req) {
                enteredGet.countDown();
                try {
                    assertTrue(allowGetReturn.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                DefaultGoApiResponse resp = new DefaultGoApiResponse(200);
                resp.setResponseBody("{\"api_key\":\"pk_test_stale_key\",\"api_secret\":\"sk_test_stale\",\"check_connectivity\":\"true\"}");
                return resp;
            }
        });

        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<GoPluginApiResponse> inFlight = pool.submit(() ->
                    plugin.handle(request("stage-status", stageStatusJson("Passed", "Passed"))));

            assertTrue(enteredGet.await(5, TimeUnit.SECONDS));

            // Concurrent plugin-settings-changed arrives while GET is in flight
            GoPluginApiResponse changed = plugin.handle(request(
                    "go.plugin-settings.plugin-settings-changed",
                    "{\"api_key\":\"pk_test_newer_key\",\"api_secret\":\"sk_test_newer\",\"check_connectivity\":\"true\"}"
            ));
            assertEquals(200, changed.responseCode());

            // Let stale GET finish; newer settings must win for BOTH the in-flight and subsequent notifications
            allowGetReturn.countDown();
            GoPluginApiResponse first = inFlight.get(5, TimeUnit.SECONDS);
            assertEquals("success", MiniJson.getString(MiniJson.parseObject(first.responseBody()), "status"));

            GoPluginApiResponse second = plugin.handle(request("stage-status", stageStatusJson("Passed", "Passed")));
            assertEquals("success", MiniJson.getString(MiniJson.parseObject(second.responseBody()), "status"));

            assertEquals(2, authHeaders.size());
            assertTrue(authHeaders.get(0).startsWith("HMAC-SHA256 pk_test_newer_key:"));
            assertTrue(authHeaders.get(1).startsWith("HMAC-SHA256 pk_test_newer_key:"));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void smokeChecksRejectNonTestInvoiceInvalidInvoiceIdAndHashLongOrderIds() throws Exception {
        AtomicInteger scenario = new AtomicInteger(1);
        server.createContext("/v1/invoices", ex -> {
            String path = ex.getRequestURI().getRawPath();
            pathsHit.add(ex.getRequestMethod() + " " + path);
            ex.getRequestBody().readAllBytes();
            if (scenario.get() == 1) {
                // LOW-6: API unexpectedly returns is_test=false
                sendJson(ex, 201, "{\"invoice_id\":\"inv_live_oops\",\"is_test\":false}");
            } else {
                // HIGH-1: API returns traversal invoice_id
                sendJson(ex, 201, "{\"invoice_id\":\"../escape\",\"is_test\":true}");
            }
        });
        server.start();

        PaymosNotificationPlugin plugin = newPluginAgainstLoopback();
        plugin.handle(request(
                "go.plugin-settings.plugin-settings-changed",
                "{\"api_key\":\"pk_test_12345678\",\"api_secret\":\"sk_test_secret\","
                        + "\"project_id\":\"prj_smoke\",\"check_connectivity\":\"false\",\"sandbox_smoke_on_pass\":\"true\"}"
        ));

        // LOW-6: fails closed before calling cancelInvoice
        GoPluginApiResponse nonTestResp = plugin.handle(request("stage-status", stageStatusJson("Passed", "Passed")));
        assertEquals("failure", MiniJson.getString(MiniJson.parseObject(nonTestResp.responseBody()), "status"));
        assertEquals(List.of("POST /v1/invoices"), pathsHit);

        // HIGH-1: traversal invoice_id rejected before calling cancelInvoice
        pathsHit.clear();
        scenario.set(2);
        GoPluginApiResponse badIdResp = plugin.handle(request("stage-status", stageStatusJson("Passed", "Passed")));
        assertEquals("failure", MiniJson.getString(MiniJson.parseObject(badIdResp.responseBody()), "status"));
        assertEquals(List.of("POST /v1/invoices"), pathsHit);

        // LOW-1: long pipeline names sharing an 85-char prefix hash to distinct 96-char external_order_ids
        String prefix = "a".repeat(85);
        String id1 = PaymosNotificationPlugin.buildSmokeExternalOrderId(prefix + "-alpha", "1", "deploy", "1");
        String id2 = PaymosNotificationPlugin.buildSmokeExternalOrderId(prefix + "-beta", "1", "deploy", "1");
        assertEquals(96, id1.length());
        assertEquals(96, id2.length());
        assertFalse(id1.equals(id2));
        assertTrue(id1.charAt(79) == '_');
    }
}
