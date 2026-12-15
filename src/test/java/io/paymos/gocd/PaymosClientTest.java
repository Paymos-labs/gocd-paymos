package io.paymos.gocd;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PaymosClientTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(1700000000L), ZoneOffset.UTC);

    private HttpServer server;
    private String baseUrl;
    private final List<RecordedRequest> recorded = new CopyOnWriteArrayList<>();

    private record RecordedRequest(
            String method,
            String rawPath,
            String rawQuery,
            String authorization,
            String timestamp,
            String userAgent,
            String body
    ) {
    }

    @BeforeEach
    void startLoopbackServer() throws IOException {
        recorded.clear();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopLoopbackServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    private PaymosClient newTestClient(String apiKey, String apiSecret) {
        return new PaymosClient(
                apiKey,
                apiSecret,
                baseUrl,
                FIXED_CLOCK,
                2,
                Duration.ofMillis(10),
                Duration.ofSeconds(5),
                PaymosClient.DEFAULT_MAX_RESPONSE_BYTES
        );
    }

    private void record(HttpExchange exchange, String body) {
        recorded.add(new RecordedRequest(
                exchange.getRequestMethod(),
                exchange.getRequestURI().getRawPath(),
                exchange.getRequestURI().getRawQuery(),
                exchange.getRequestHeaders().getFirst("Authorization"),
                exchange.getRequestHeaders().getFirst("X-Request-Timestamp"),
                exchange.getRequestHeaders().getFirst("User-Agent"),
                body
        ));
    }

    private static String readBody(HttpExchange exchange) throws IOException {
        return new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    @Test
    void productionConstructorLocksBaseUrlToSharedApiHost() {
        PaymosClient prodClient = new PaymosClient("pk_test_key", "sk_test_secret");
        assertEquals("https://api.paymos.io", prodClient.baseUrl());
        assertEquals(PaymosSecurity.KeyEnvironment.SANDBOX, prodClient.keyMetadata().environment());
    }

    @Test
    void getTimeCreateGetCancelListAndBalancesEndToEnd() {
        server.createContext("/v1/time", ex -> {
            record(ex, readBody(ex));
            sendJson(ex, 200, "{\"server_time\":1700000003}");
        });
        server.createContext("/v1/invoices", ex -> {
            String body = readBody(ex);
            record(ex, body);
            String path = ex.getRequestURI().getRawPath();
            if ("POST".equals(ex.getRequestMethod()) && "/v1/invoices".equals(path)) {
                sendJson(ex, 201, "{\"invoice_id\":\"inv_prod_1\",\"status\":\"awaiting_client\",\"payment_url\":\"https://checkout.paymos.io/invoice/inv_prod_1\"}");
            } else if ("GET".equals(ex.getRequestMethod()) && "/v1/invoices/inv_prod_1".equals(path)) {
                sendJson(ex, 200, "{\"invoice_id\":\"inv_prod_1\",\"status\":\"awaiting_client\",\"payment_url\":\"https://pay.paymos.io/i/inv_prod_1\"}");
            } else if ("POST".equals(ex.getRequestMethod()) && path.endsWith("/cancel")) {
                sendJson(ex, 200, "{\"status\":\"cancelled\"}");
            } else if ("GET".equals(ex.getRequestMethod()) && "/v1/invoices".equals(path)) {
                sendJson(ex, 200, "{\"items\":[]}");
            } else {
                sendJson(ex, 404, "{}");
            }
        });
        server.createContext("/v1/balances", ex -> {
            record(ex, readBody(ex));
            sendJson(ex, 200, "{\"balances\":[{\"currency\":\"USDT\",\"available\":\"120.50\"}]}");
        });
        server.start();

        PaymosClient payClient = newTestClient("pk_test_key", "sk_test_secret");

        // 1. GET /v1/time
        PaymosClient.ServerTimeResult time = payClient.getTime();
        assertEquals(1700000003L, time.serverTime());
        assertEquals(1700000000L, time.localTime());
        assertEquals(3L, time.skewSeconds());
        assertEquals("paymos-gocd/1.0.0", recorded.get(0).userAgent());
        assertEquals("1700000000", recorded.get(0).timestamp());

        // 2. POST /v1/invoices with multi products (null optional description omitted)
        PaymosClient.ApiResponse created = payClient.createInvoice(new PaymosClient.CreateInvoiceRequest(
                "prj_1",
                "59.00",
                "usd",
                "order-multi",
                List.of(
                        new PaymosClient.InvoiceProduct("Studio Pro", "One-month access", 2, "24.50"),
                        new PaymosClient.InvoiceProduct("Priority Support", null, 1, "12.00")
                )
        ));
        assertTrue(created.isSuccess());
        assertEquals("https://checkout.paymos.io/invoice/inv_prod_1", created.validatedCheckoutUrl().toString());
        assertFalse(recorded.get(1).body().contains("\"description\":null"));
        assertTrue(recorded.get(1).body().contains("\"currency\":\"USD\""));

        // 3. GET /v1/invoices/{id}
        PaymosClient.ApiResponse fetched = payClient.getInvoice("inv_prod_1");
        assertEquals("https://pay.paymos.io/i/inv_prod_1", fetched.validatedCheckoutUrl().toString());

        // 4. GET /v1/invoices matching exact get_query_signing vector
        payClient.listInvoices(new PaymosClient.InvoiceListFilter(50, null, "prj/a", List.of("paid_over", "paid")));
        RecordedRequest listReq = recorded.get(3);
        assertEquals("limit=50&project_id=prj%2Fa&status=paid&status=paid_over", listReq.rawQuery());
        assertEquals(
                "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
                listReq.authorization()
        );

        // 5. POST /v1/invoices/{id}/cancel empty body matching exact post_empty_body_signing vector
        payClient.cancelInvoice("inv_74BPZFhr9qy9Uz2fbRkdJX");
        RecordedRequest emptyCancel = recorded.get(4);
        assertEquals("", emptyCancel.body());
        assertEquals(
                "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
                emptyCancel.authorization()
        );

        // 6. POST /v1/invoices/{id}/cancel with reason + UTF-16 limit check
        payClient.cancelInvoice("inv_prod_1", "GoCD smoke test");
        assertEquals("{\"reason\":\"GoCD smoke test\"}", recorded.get(5).body());
        assertThrows(IllegalArgumentException.class, () -> payClient.cancelInvoice("inv_prod_1", "a".repeat(501)));

        // 7. GET /v1/balances with payout key
        PaymosClient payoutClient = newTestClient("rk_test_key", "rs_test_secret");
        PaymosClient.ApiResponse balances = payoutClient.getBalances();
        assertTrue(balances.isSuccess());
        assertTrue(recorded.get(6).authorization().startsWith("HMAC-SHA256 rk_test_key:"));
    }

    @Test
    void neverFollowsRedirectsAndRespectsRetryPolicy() {
        AtomicInteger redirectTargetHits = new AtomicInteger();
        AtomicInteger get500Attempts = new AtomicInteger();
        AtomicInteger post500Attempts = new AtomicInteger();
        AtomicInteger post429Attempts = new AtomicInteger();

        server.createContext("/redirected-secret-sink", ex -> {
            redirectTargetHits.incrementAndGet();
            sendJson(ex, 200, "{\"server_time\":1700000000}");
        });
        server.createContext("/v1/time", ex -> {
            readBody(ex);
            ex.getResponseHeaders().set("Location", baseUrl + "/redirected-secret-sink");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/v1/balances", ex -> {
            readBody(ex);
            if (get500Attempts.incrementAndGet() == 1) {
                sendJson(ex, 503, "{\"title\":\"Unavailable\",\"status\":503,\"code\":\"unavailable\"}");
            } else {
                sendJson(ex, 200, "{\"balances\":[]}");
            }
        });
        server.createContext("/v1/invoices/inv_500/cancel", ex -> {
            readBody(ex);
            post500Attempts.incrementAndGet();
            sendJson(ex, 500, "{\"title\":\"Server Error\",\"status\":500,\"code\":\"server\"}");
        });
        server.createContext("/v1/invoices/inv_429/cancel", ex -> {
            readBody(ex);
            if (post429Attempts.incrementAndGet() == 1) {
                ex.getResponseHeaders().set("Retry-After", "0");
                sendJson(ex, 429, "{\"title\":\"Rate Limited\",\"status\":429,\"code\":\"rate_limit\"}");
            } else {
                sendJson(ex, 200, "{\"status\":\"cancelled\"}");
            }
        });
        server.start();

        PaymosClient payClient = newTestClient("pk_test_key", "sk_test_secret");

        // Redirect refused and target never called
        PaymosClient.PaymosClientException redirEx =
                assertThrows(PaymosClient.PaymosClientException.class, payClient::getTime);
        assertEquals(302, redirEx.statusCode());
        assertEquals(0, redirectTargetHits.get());

        // Safe GET retries on 503
        PaymosClient payoutClient = newTestClient("rk_test_key", "rs_test_secret");
        assertTrue(payoutClient.getBalances().isSuccess());
        assertEquals(2, get500Attempts.get());

        // POST does NOT retry on 500
        assertThrows(PaymosClient.PaymosClientException.class, () -> payClient.cancelInvoice("inv_500"));
        assertEquals(1, post500Attempts.get());

        // POST retries on 429
        assertTrue(payClient.cancelInvoice("inv_429").isSuccess());
        assertEquals(2, post429Attempts.get());
    }

    @Test
    void rejectsTraversalIdsNeverRetriesOversizedOrPut429AndRedactsJsonEscapedSecrets() {
        String trickySecret = "sk_test_quote\"back\\slash_42";
        AtomicInteger oversizedFixedAttempts = new AtomicInteger();
        AtomicInteger oversizedChunkedAttempts = new AtomicInteger();
        AtomicInteger put429Attempts = new AtomicInteger();

        server.createContext("/v1/time", ex -> {
            readBody(ex);
            String escapedDetail = MiniJson.stringify("Bad secret " + trickySecret);
            String escapedTitle = MiniJson.stringify("Unauthorized " + trickySecret);
            String escapedErrMsg = MiniJson.stringify("Failed " + trickySecret);
            sendJson(ex, 401,
                    "{\"type\":\"https://paymos.io/docs/errors/codes#unauthorized\","
                            + "\"title\":" + escapedTitle + ","
                            + "\"status\":9999999999,"
                            + "\"detail\":" + escapedDetail + ","
                            + "\"code\":\"unauthorized\","
                            + "\"errors\":[{\"code\":\"bad_sig\",\"field\":\"auth\",\"message\":" + escapedErrMsg + "}]}");
        });
        server.createContext("/v1/invoices/inv_evil", ex -> {
            readBody(ex);
            sendJson(ex, 200, "{\"invoice_id\":\"inv_evil\",\"payment_url\":\"https://evil.example/phish\"}");
        });
        server.createContext("/v1/balances", ex -> {
            readBody(ex);
            oversizedFixedAttempts.incrementAndGet();
            sendJson(ex, 200, "{\"pad\":\"" + "x".repeat(4096) + "\"}");
        });
        server.createContext("/v1/chunked-huge", ex -> {
            readBody(ex);
            oversizedChunkedAttempts.incrementAndGet();
            byte[] payload = ("{\"pad\":\"" + "y".repeat(4096) + "\"}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, 0);
            ex.getResponseBody().write(payload);
            ex.close();
        });
        server.createContext("/v1/put-429", ex -> {
            readBody(ex);
            put429Attempts.incrementAndGet();
            ex.getResponseHeaders().set("Retry-After", "0");
            sendJson(ex, 429, "{\"title\":\"Rate Limited\",\"status\":429,\"code\":\"rate_limit\"}");
        });
        server.start();

        PaymosClient client = new PaymosClient(
                "pk_test_key", trickySecret, baseUrl, FIXED_CLOCK, 2, Duration.ofMillis(10), Duration.ofSeconds(5), 2048);

        // HIGH-1: dot/traversal/slash IDs rejected before any HTTP call
        assertThrows(IllegalArgumentException.class, () -> client.getInvoice(".."));
        assertThrows(IllegalArgumentException.class, () -> client.getInvoice("."));
        assertThrows(IllegalArgumentException.class, () -> client.cancelInvoice(".."));
        assertThrows(IllegalArgumentException.class, () -> client.cancelInvoice("."));
        assertThrows(IllegalArgumentException.class, () -> client.cancelInvoice("inv/bad", "reason"));

        // MEDIUM-6 + LOW-5: parses ProblemDetails despite secret containing quotes/backslashes, redacts all fields, bounds status
        PaymosClient.PaymosClientException authEx =
                assertThrows(PaymosClient.PaymosClientException.class, client::getTime);
        assertEquals(401, authEx.statusCode());
        assertNotNull(authEx.problemDetails());
        assertEquals(401, authEx.problemDetails().status());
        assertEquals("unauthorized", authEx.problemDetails().code());
        assertFalse(authEx.getMessage().contains(trickySecret));
        assertFalse(authEx.problemDetails().title().contains(trickySecret));
        assertFalse(authEx.problemDetails().detail().contains(trickySecret));
        assertFalse(authEx.problemDetails().errors().get(0).message().contains(trickySecret));

        // Unsafe checkout URL rejected
        assertThrows(PaymosClient.PaymosClientException.class, () -> client.getInvoice("inv_evil"));

        // MEDIUM-4: oversized GET (both fixed Content-Length and chunked) fails fast and NEVER retries
        assertThrows(PaymosClient.PaymosClientException.class, client::getBalances);
        assertEquals(1, oversizedFixedAttempts.get());
        assertThrows(PaymosClient.PaymosClientException.class, () -> client.execute("GET", "/v1/chunked-huge", "", null));
        assertEquals(1, oversizedChunkedAttempts.get());

        // LOW-4: PUT 429 is NOT retried
        assertThrows(PaymosClient.PaymosClientException.class, () -> client.execute("PUT", "/v1/put-429", "", null));
        assertEquals(1, put429Attempts.get());

        // LOW-5: out-of-range status falls back to HTTP status
        PaymosClient.ProblemDetails lowStatus = PaymosClient.parseProblemDetails(
                400, Map.of("title", "Bad", "status", 50L, "code", "bad_request"));
        assertNotNull(lowStatus);
        assertEquals(400, lowStatus.status());
    }
}
