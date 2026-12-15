package io.paymos.gocd;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLParameters;

/**
 * Pure JDK ({@link HttpClient}) Paymos Merchant API client locked to {@value #API_BASE_URL}.
 *
 * <p>Both Production ({@code pk_live_*} / {@code rk_live_*}) and Sandbox ({@code pk_test_*} /
 * {@code rk_test_*}) share the single host {@value #API_BASE_URL}. Enforces strict TLS
 * (TLSv1.3/TLSv1.2 with HTTPS hostname verification), disables HTTP redirects
 * ({@link HttpClient.Redirect#NEVER}) so signed {@code Authorization} headers cannot be forwarded,
 * caps response body size, validates returned checkout {@code payment_url} values, and redacts
 * secrets from all errors.
 */
public final class PaymosClient {

    /** Single shared Paymos Merchant API host for both Production and Sandbox. */
    public static final String API_BASE_URL = "https://api.paymos.io";

    /** Canonical User-Agent header value ({@code paymos-*} prefix). */
    public static final String USER_AGENT = "paymos-gocd/1.0.0";

    /** Default maximum response body size (2 MiB). */
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

    /** Default per-request HTTP timeout. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(15);

    /** Default maximum retries aligned with Paymos SDK conformance. */
    public static final int DEFAULT_MAX_RETRIES = 2;

    /** Default initial retry backoff delay aligned with Paymos SDK conformance. */
    public static final Duration DEFAULT_BASE_DELAY = Duration.ofMillis(150);

    private static final Set<String> SAFE_RETRY_METHODS = Set.of("GET", "HEAD", "OPTIONS");

    private static final class ResponseTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        ResponseTooLargeException(String message) {
            super(message);
        }
    }

    /** Structured RFC 9457 Problem Details field error entry. */
    public record ProblemError(String code, String field, String message) {
    }

    /** Structured RFC 9457 Problem Details parsed from non-2xx responses. */
    public record ProblemDetails(
            String type,
            String title,
            Integer status,
            String detail,
            String code,
            String field,
            List<ProblemError> errors
    ) {
    }

    /** Outcome of a single Paymos Merchant API call. */
    public record ApiResponse(
            int statusCode,
            String method,
            String pathAndQuery,
            long elapsedMillis,
            String rawBody,
            Object parsedJson,
            URI validatedCheckoutUrl
    ) {
        public boolean isSuccess() {
            return statusCode >= 200 && statusCode < 300;
        }
    }

    /** Parsed {@code GET /v1/time} response with clock skew in seconds. */
    public record ServerTimeResult(long serverTime, long localTime, long skewSeconds, ApiResponse raw) {
    }

    /** Line item for {@code POST /v1/invoices} {@code products} array. */
    public record InvoiceProduct(
            String title,
            String description,
            int quantity,
            String unitAmount
    ) {
    }

    /** Request parameters for {@code POST /v1/invoices}. */
    public record CreateInvoiceRequest(
            String projectId,
            String amount,
            String currency,
            String externalOrderId,
            List<InvoiceProduct> products
    ) {
        public CreateInvoiceRequest(String projectId, String amount, String currency, String externalOrderId) {
            this(projectId, amount, currency, externalOrderId, null);
        }
    }

    /** Optional filter parameters for {@code GET /v1/invoices}. */
    public record InvoiceListFilter(
            Integer limit,
            String cursor,
            String projectId,
            List<String> statuses
    ) {
        public static InvoiceListFilter empty() {
            return new InvoiceListFilter(null, null, null, List.of());
        }
    }

    /** Secret-redacted exception raised on transport, size-limit, protocol, or HTTP error responses. */
    public static final class PaymosClientException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final int statusCode;
        private final transient ProblemDetails problemDetails;

        public PaymosClientException(String message, int statusCode, ProblemDetails problemDetails, Throwable cause) {
            super(message, cause);
            this.statusCode = statusCode;
            this.problemDetails = problemDetails;
        }

        public int statusCode() {
            return statusCode;
        }

        public ProblemDetails problemDetails() {
            return problemDetails;
        }
    }

    private final String apiKey;
    private final String apiSecret;
    private final PaymosSecurity.KeyMetadata keyMetadata;
    private final String baseUrl;
    private final HttpClient httpClient;
    private final Clock clock;
    private final int maxRetries;
    private final Duration baseDelay;
    private final Duration timeout;
    private final int maxResponseBytes;

    /**
     * Creates a production-hardened Paymos Merchant API client locked to {@value #API_BASE_URL}.
     *
     * @param apiKey Paymos Merchant API key ({@code pk_live_*}, {@code pk_test_*}, {@code rk_live_*}, {@code rk_test_*})
     * @param apiSecret Paymos Merchant API signing secret
     */
    public PaymosClient(String apiKey, String apiSecret) {
        this(
                apiKey,
                apiSecret,
                API_BASE_URL,
                SharedHttpClientHolder.INSTANCE,
                Clock.systemUTC(),
                DEFAULT_MAX_RETRIES,
                DEFAULT_BASE_DELAY,
                DEFAULT_TIMEOUT,
                DEFAULT_MAX_RESPONSE_BYTES
        );
    }

    /**
     * Package-private constructor for deterministic loopback {@code HttpServer} unit tests.
     */
    PaymosClient(
            String apiKey,
            String apiSecret,
            String loopbackBaseUrl,
            Clock clock,
            int maxRetries,
            Duration baseDelay,
            Duration timeout,
            int maxResponseBytes
    ) {
        this(
                apiKey,
                apiSecret,
                PaymosSecurity.validateLoopbackBaseUrl(loopbackBaseUrl),
                SharedHttpClientHolder.INSTANCE,
                clock,
                maxRetries,
                baseDelay,
                timeout,
                maxResponseBytes
        );
    }

    private PaymosClient(
            String apiKey,
            String apiSecret,
            String normalizedBaseUrl,
            HttpClient httpClient,
            Clock clock,
            int maxRetries,
            Duration baseDelay,
            Duration timeout,
            int maxResponseBytes
    ) {
        this.keyMetadata = PaymosSecurity.classifyApiKey(apiKey);
        PaymosSecurity.validateApiSecret(apiSecret);
        if (maxRetries < 0 || maxRetries > 5) {
            throw new IllegalArgumentException("maxRetries must be between 0 and 5.");
        }
        if (baseDelay == null || baseDelay.isNegative()) {
            throw new IllegalArgumentException("baseDelay must not be negative.");
        }
        if (timeout == null || timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout must be positive.");
        }
        if (maxResponseBytes < 1024 || maxResponseBytes > 16 * 1024 * 1024) {
            throw new IllegalArgumentException("maxResponseBytes must be between 1 KiB and 16 MiB.");
        }
        this.apiKey = apiKey;
        this.apiSecret = apiSecret;
        this.baseUrl = Objects.requireNonNull(normalizedBaseUrl, "normalizedBaseUrl");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.maxRetries = maxRetries;
        this.baseDelay = baseDelay;
        this.timeout = timeout;
        this.maxResponseBytes = maxResponseBytes;
    }

    /** Returns validated key role, environment, and masked key display value. */
    public PaymosSecurity.KeyMetadata keyMetadata() {
        return keyMetadata;
    }

    /** Returns the locked API origin URL. */
    public String baseUrl() {
        return baseUrl;
    }

    /**
     * Calls {@code GET /v1/time} and returns the server Unix timestamp and local clock skew.
     */
    public ServerTimeResult getTime() {
        ApiResponse res = execute("GET", "/v1/time", "", null);
        if (!(res.parsedJson() instanceof Map<?, ?>)) {
            throw new PaymosClientException("GET /v1/time did not return a JSON object.", res.statusCode(), null, null);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) res.parsedJson();
        Long serverTime = MiniJson.getLong(obj, "server_time");
        if (serverTime == null) {
            throw new PaymosClientException(
                    "GET /v1/time response is missing numeric field server_time.", res.statusCode(), null, null);
        }
        long local = clock.instant().getEpochSecond();
        return new ServerTimeResult(serverTime, local, serverTime - local, res);
    }

    /**
     * Calls {@code POST /v1/invoices} and validates any returned checkout {@code payment_url}.
     */
    public ApiResponse createInvoice(CreateInvoiceRequest request) {
        Objects.requireNonNull(request, "request");
        String projectId = PaymosSecurity.validateProjectId(request.projectId());
        if (request.amount() == null || request.amount().isBlank()) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        if (request.currency() == null || request.currency().isBlank()) {
            throw new IllegalArgumentException("Invoice currency is required.");
        }
        if (request.externalOrderId() == null || request.externalOrderId().isBlank()) {
            throw new IllegalArgumentException("External order ID is required.");
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("project_id", projectId);
        payload.put("amount", request.amount().trim());
        payload.put("currency", request.currency().trim().toUpperCase(Locale.ROOT));
        payload.put("external_order_id", request.externalOrderId().trim());

        if (request.products() != null && !request.products().isEmpty()) {
            if (request.products().size() > 50) {
                throw new IllegalArgumentException("Invoice products cannot exceed 50 items.");
            }
            List<Map<String, Object>> productMaps = new ArrayList<>(request.products().size());
            for (InvoiceProduct item : request.products()) {
                Objects.requireNonNull(item, "product item");
                if (item.title() == null || item.title().isBlank()) {
                    throw new IllegalArgumentException("Product title is required.");
                }
                if (item.quantity() < 1) {
                    throw new IllegalArgumentException("Product quantity must be at least 1.");
                }
                if (item.unitAmount() == null || item.unitAmount().isBlank()) {
                    throw new IllegalArgumentException("Product unit_amount is required.");
                }
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("title", item.title());
                if (item.description() != null && !item.description().isBlank()) {
                    entry.put("description", item.description());
                }
                entry.put("quantity", item.quantity());
                entry.put("unit_amount", item.unitAmount().trim());
                productMaps.add(entry);
            }
            payload.put("products", productMaps);
        }

        return execute("POST", "/v1/invoices", "", MiniJson.stringify(payload));
    }

    /**
     * Calls {@code GET /v1/invoices/{id}} and validates any returned checkout {@code payment_url}.
     */
    public ApiResponse getInvoice(String invoiceId) {
        String encodedId = PaymosSigner.encodePathSegment(requireId(invoiceId, "Invoice ID"));
        return execute("GET", "/v1/invoices/" + encodedId, "", null);
    }

    /**
     * Calls {@code GET /v1/invoices} with deterministic RFC 3986 sorted query parameters.
     */
    public ApiResponse listInvoices(InvoiceListFilter filter) {
        InvoiceListFilter effective = filter == null ? InvoiceListFilter.empty() : filter;
        Map<String, Object> queryParams = new LinkedHashMap<>();
        if (effective.limit() != null) {
            if (effective.limit() < 1 || effective.limit() > 100) {
                throw new IllegalArgumentException("limit must be between 1 and 100.");
            }
            queryParams.put("limit", effective.limit());
        }
        if (effective.cursor() != null && !effective.cursor().isBlank()) {
            queryParams.put("cursor", effective.cursor().trim());
        }
        if (effective.projectId() != null && !effective.projectId().isBlank()) {
            queryParams.put("project_id", effective.projectId().trim());
        }
        if (effective.statuses() != null && !effective.statuses().isEmpty()) {
            queryParams.put("status", effective.statuses());
        }
        String query = PaymosSigner.buildQuery(queryParams);
        return execute("GET", "/v1/invoices", query, null);
    }

    /**
     * Calls {@code POST /v1/invoices/{id}/cancel} with an empty request body (signing {@code body_hash = ""}).
     */
    public ApiResponse cancelInvoice(String invoiceId) {
        String encodedId = PaymosSigner.encodePathSegment(requireId(invoiceId, "Invoice ID"));
        return execute("POST", "/v1/invoices/" + encodedId + "/cancel", "", null);
    }

    /**
     * Calls {@code POST /v1/invoices/{id}/cancel} with a JSON {@code {"reason":...}} body
     * (1..500 UTF-16 code units).
     */
    public ApiResponse cancelInvoice(String invoiceId, String reason) {
        String encodedId = PaymosSigner.encodePathSegment(requireId(invoiceId, "Invoice ID"));
        if (reason == null || reason.isBlank()) {
            throw new IllegalArgumentException("Cancellation reason is required (1-500 characters).");
        }
        String trimmed = reason.trim();
        if (trimmed.length() > 500) {
            throw new IllegalArgumentException("Cancellation reason must not exceed 500 characters.");
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("reason", trimmed);
        return execute("POST", "/v1/invoices/" + encodedId + "/cancel", "", MiniJson.stringify(payload));
    }

    /**
     * Calls {@code GET /v1/balances}. Requires a Payout key ({@code rk_live_*} or {@code rk_test_*}).
     */
    public ApiResponse getBalances() {
        return execute("GET", "/v1/balances", "", null);
    }

    ApiResponse execute(String method, String path, String query, String jsonBody) {
        String upperMethod = method.toUpperCase(Locale.ROOT);
        String safeQuery = query == null ? "" : query;
        byte[] bodyBytes = (jsonBody == null || jsonBody.isEmpty())
                ? new byte[0]
                : jsonBody.getBytes(StandardCharsets.UTF_8);

        long startNanos = System.nanoTime();
        for (int attempt = 0; attempt <= maxRetries; attempt++) {
            String timestamp = Long.toString(clock.instant().getEpochSecond());
            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(URI.create(baseUrl + path + safeQuery))
                    .timeout(timeout)
                    .header("Authorization", PaymosSigner.authorizationHeader(
                            apiKey, apiSecret, timestamp, upperMethod, path, safeQuery, bodyBytes))
                    .header(PaymosSigner.REQUEST_TIMESTAMP_HEADER, timestamp)
                    .header("Accept", "application/json")
                    .header("User-Agent", USER_AGENT);
            if (bodyBytes.length > 0) {
                reqBuilder.header("Content-Type", "application/json");
            }
            HttpRequest.BodyPublisher publisher = bodyBytes.length == 0
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofByteArray(bodyBytes);
            reqBuilder.method(upperMethod, publisher);

            HttpResponse<String> httpResp;
            try {
                httpResp = sendBounded(reqBuilder.build());
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new PaymosClientException("Paymos API request was interrupted.", 0, null, interrupted);
            } catch (ResponseTooLargeException tooLarge) {
                throw new PaymosClientException(
                        "Paymos API response exceeded maximum size limit (" + maxResponseBytes + " bytes).",
                        0,
                        null,
                        null
                );
            } catch (Exception failure) {
                if (attempt < maxRetries && SAFE_RETRY_METHODS.contains(upperMethod)) {
                    sleepQuietly(backoffDelay(attempt));
                    continue;
                }
                throw new PaymosClientException(
                        "Paymos API request failed (" + failure.getClass().getSimpleName() + ").",
                        0,
                        null,
                        null
                );
            }

            int status = httpResp.statusCode();
            boolean retryable429 = status == 429
                    && (SAFE_RETRY_METHODS.contains(upperMethod) || "POST".equals(upperMethod));
            boolean retryable5xx = status >= 500 && SAFE_RETRY_METHODS.contains(upperMethod);
            if (attempt < maxRetries && (retryable429 || retryable5xx)) {
                sleepQuietly(resolveRetryDelay(httpResp.headers().map(), attempt));
                continue;
            }

            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
            String originalBody = httpResp.body();
            Object parsed = tryParseJson(originalBody);
            String redactedBody = PaymosSecurity.redactSecrets(originalBody, apiSecret);

            if (status >= 300 && status < 400) {
                throw new PaymosClientException(
                        "Paymos API returned an unexpected HTTP redirect (" + status + ").",
                        status,
                        null,
                        null
                );
            }

            if (status < 200 || status >= 300) {
                ProblemDetails problem = parseProblemDetails(status, parsed, apiSecret);
                String summary = PaymosSecurity.redactSecrets(formatApiError(status, problem), apiSecret);
                throw new PaymosClientException(summary, status, problem, null);
            }

            URI checkoutUrl = extractAndValidateCheckoutUrl(status, parsed);
            return new ApiResponse(
                    status,
                    upperMethod,
                    path + safeQuery,
                    elapsedMs,
                    redactedBody,
                    parsed,
                    checkoutUrl
            );
        }
        throw new IllegalStateException("Unexpected retry loop termination.");
    }

    private HttpResponse<String> sendBounded(HttpRequest request) throws Exception {
        CompletableFuture<HttpResponse<String>> future = httpClient.sendAsync(request, info -> {
            long contentLength = info.headers().firstValueAsLong("Content-Length").orElse(-1L);
            if (contentLength > maxResponseBytes) {
                return new RejectTooLargeBodySubscriber(maxResponseBytes);
            }
            return new BoundedUtf8BodySubscriber(maxResponseBytes);
        });
        try {
            return future.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (TimeoutException timeoutEx) {
            future.cancel(true);
            throw new HttpTimeoutException("Paymos API request timed out.");
        } catch (InterruptedException interrupted) {
            future.cancel(true);
            throw interrupted;
        } catch (ExecutionException execEx) {
            if (execEx.getCause() instanceof Exception cause) {
                throw cause;
            }
            throw execEx;
        }
    }

    private static final class SharedHttpClientHolder {
        private static final AtomicInteger THREAD_COUNTER = new AtomicInteger(1);
        static final HttpClient INSTANCE = createClient();

        private static HttpClient createClient() {
            ClassLoader previousCl = Thread.currentThread().getContextClassLoader();
            ClassLoader systemCl = ClassLoader.getSystemClassLoader();
            ThreadPoolExecutor daemonExecutor = new ThreadPoolExecutor(
                    4,
                    16,
                    60L,
                    TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(256),
                    runnable -> {
                        Thread t = new Thread(runnable, "paymos-gocd-http-" + THREAD_COUNTER.getAndIncrement());
                        t.setDaemon(true);
                        t.setContextClassLoader(systemCl);
                        return t;
                    },
                    new ThreadPoolExecutor.AbortPolicy()
            );
            daemonExecutor.allowCoreThreadTimeOut(true);
            SSLParameters tlsParams = new SSLParameters();
            tlsParams.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
            tlsParams.setEndpointIdentificationAlgorithm("HTTPS");
            try {
                Thread.currentThread().setContextClassLoader(systemCl);
                return HttpClient.newBuilder()
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .connectTimeout(Duration.ofSeconds(10))
                        .sslParameters(tlsParams)
                        .executor(daemonExecutor)
                        .build();
            } finally {
                Thread.currentThread().setContextClassLoader(previousCl);
            }
        }
    }

    private static final class RejectTooLargeBodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private final int maxBytes;

        RejectTooLargeBodySubscriber(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            subscription.cancel();
            result.completeExceptionally(new ResponseTooLargeException(
                    "Paymos API response Content-Length exceeds maximum size limit (" + maxBytes + " bytes)."));
        }

        @Override
        public void onNext(List<ByteBuffer> item) {
            // Cancelled immediately in onSubscribe
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            if (!result.isDone()) {
                result.completeExceptionally(new ResponseTooLargeException(
                        "Paymos API response Content-Length exceeds maximum size limit (" + maxBytes + " bytes)."));
            }
        }
    }

    private static final class BoundedUtf8BodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private int totalBytes;

        BoundedUtf8BodySubscriber(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer buf : items) {
                int remaining = buf.remaining();
                if (remaining == 0) {
                    continue;
                }
                if (totalBytes > maxBytes - remaining) {
                    if (subscription != null) {
                        subscription.cancel();
                    }
                    result.completeExceptionally(new ResponseTooLargeException(
                            "Paymos API response exceeded maximum size limit (" + maxBytes + " bytes)."));
                    return;
                }
                byte[] bytes = new byte[remaining];
                buf.get(bytes);
                buffer.write(bytes, 0, remaining);
                totalBytes += remaining;
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            if (!result.isDone()) {
                result.complete(buffer.toString(StandardCharsets.UTF_8));
            }
        }
    }

    private static URI extractAndValidateCheckoutUrl(int status, Object parsed) {
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) parsed;
        String rawUrl = MiniJson.getString(obj, "payment_url");
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        try {
            return PaymosSecurity.validateCheckoutUrl(rawUrl);
        } catch (IllegalArgumentException ex) {
            throw new PaymosClientException(
                    "Paymos API response contained an unsafe checkout payment_url.",
                    status,
                    null,
                    null
            );
        }
    }

    private static Object tryParseJson(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            return MiniJson.parse(body);
        } catch (MiniJson.JsonException ignored) {
            return null;
        }
    }

    static ProblemDetails parseProblemDetails(int status, Object parsed) {
        return parseProblemDetails(status, parsed, null);
    }

    static ProblemDetails parseProblemDetails(int status, Object parsed, String apiSecret) {
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) parsed;
        String type = redactNullable(MiniJson.getString(map, "type"), apiSecret);
        String title = redactNullable(MiniJson.getString(map, "title"), apiSecret);
        Long problemStatus = MiniJson.getLong(map, "status");
        String detail = redactNullable(MiniJson.getString(map, "detail"), apiSecret);
        String code = redactNullable(MiniJson.getString(map, "code"), apiSecret);
        String field = redactNullable(MiniJson.getString(map, "field"), apiSecret);
        if (type == null && title == null && detail == null && code == null) {
            return null;
        }
        List<ProblemError> fieldErrors = new ArrayList<>();
        List<Object> rawErrors = MiniJson.getArray(map, "errors");
        if (rawErrors != null) {
            for (Object item : rawErrors) {
                if (item instanceof Map<?, ?>) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> errObj = (Map<String, Object>) item;
                    String eCode = redactNullable(MiniJson.getString(errObj, "code"), apiSecret);
                    String eField = redactNullable(MiniJson.getString(errObj, "field"), apiSecret);
                    String eMsg = redactNullable(MiniJson.getString(errObj, "message"), apiSecret);
                    if (eCode != null && eMsg != null) {
                        fieldErrors.add(new ProblemError(eCode, eField, eMsg));
                    }
                }
            }
        }
        Integer resolvedStatus = (problemStatus != null && problemStatus >= 100 && problemStatus <= 599)
                ? problemStatus.intValue()
                : status;
        return new ProblemDetails(type, title, resolvedStatus, detail, code, field, List.copyOf(fieldErrors));
    }

    private static String redactNullable(String value, String apiSecret) {
        if (value == null) {
            return null;
        }
        return PaymosSecurity.redactSecrets(value, apiSecret);
    }

    private static String formatApiError(int status, ProblemDetails problem) {
        if (problem != null) {
            StringBuilder sb = new StringBuilder("Paymos API HTTP ").append(status);
            if (problem.code() != null && !problem.code().isBlank()) {
                sb.append(" [").append(problem.code()).append("]");
            }
            if (problem.title() != null && !problem.title().isBlank()) {
                sb.append(": ").append(problem.title());
            }
            return sb.toString();
        }
        return "Paymos API HTTP " + status + ".";
    }

    private Duration resolveRetryDelay(Map<String, List<String>> headers, int attempt) {
        String retryAfter = null;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if ("Retry-After".equalsIgnoreCase(entry.getKey())
                    && entry.getValue() != null && !entry.getValue().isEmpty()) {
                retryAfter = entry.getValue().get(0);
                break;
            }
        }
        if (retryAfter != null && !retryAfter.isBlank()) {
            try {
                long secs = Long.parseLong(retryAfter.trim());
                if (secs >= 0) {
                    return Duration.ofSeconds(Math.min(secs, 30L));
                }
            } catch (NumberFormatException ignored) {
                try {
                    Duration delta = Duration.between(
                            clock.instant(),
                            ZonedDateTime.parse(retryAfter.trim(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant());
                    if (!delta.isNegative()) {
                        return delta.compareTo(Duration.ofSeconds(30)) > 0 ? Duration.ofSeconds(30) : delta;
                    }
                    return Duration.ZERO;
                } catch (DateTimeParseException ignoredDate) {
                    // Fall through to exponential backoff
                }
            }
        }
        return backoffDelay(attempt);
    }

    private Duration backoffDelay(int attempt) {
        return baseDelay.multipliedBy(1L << attempt);
    }

    private static void sleepQuietly(Duration delay) {
        if (delay == null || delay.isZero() || delay.isNegative()) {
            return;
        }
        try {
            Thread.sleep(delay.toMillis());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new PaymosClientException("Paymos retry wait interrupted.", 0, null, interrupted);
        }
    }

    private static String requireId(String value, String label) {
        return PaymosSecurity.validateResourceId(value, label);
    }
}
