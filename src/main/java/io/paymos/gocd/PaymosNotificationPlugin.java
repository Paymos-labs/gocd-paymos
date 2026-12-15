package io.paymos.gocd;

import com.thoughtworks.go.plugin.api.GoApplicationAccessor;
import com.thoughtworks.go.plugin.api.GoPlugin;
import com.thoughtworks.go.plugin.api.GoPluginIdentifier;
import com.thoughtworks.go.plugin.api.annotation.Extension;
import com.thoughtworks.go.plugin.api.exceptions.UnhandledRequestTypeException;
import com.thoughtworks.go.plugin.api.request.DefaultGoApiRequest;
import com.thoughtworks.go.plugin.api.request.GoPluginApiRequest;
import com.thoughtworks.go.plugin.api.response.DefaultGoPluginApiResponse;
import com.thoughtworks.go.plugin.api.response.GoApiResponse;
import com.thoughtworks.go.plugin.api.response.GoPluginApiResponse;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * GoCD Notification Extension v4.0 plugin for Paymos Crypto Payments ({@code https://api.paymos.io}).
 *
 * <p>Implements the complete GoCD Notification Extension v4.0 message contract with zero third-party
 * runtime dependencies:
 * <ul>
 *   <li>{@code go.plugin-settings.get-configuration}</li>
 *   <li>{@code go.plugin-settings.get-view}</li>
 *   <li>{@code go.plugin-settings.validate-configuration}</li>
 *   <li>{@code go.plugin-settings.plugin-settings-changed}</li>
 *   <li>{@code notifications-interested-in} ({@code ["stage-status"]})</li>
 *   <li>{@code stage-status} (signed {@code GET /v1/time} connectivity check and optional Sandbox
 *       invoice create/cancel smoke verification against {@code https://api.paymos.io})</li>
 * </ul>
 */
@Extension
public class PaymosNotificationPlugin implements GoPlugin {

    /** GoCD plugin ID matching {@code plugin.xml}. */
    public static final String PLUGIN_ID = "io.paymos.gocd.notification";

    /** GoCD extension type identifier. */
    public static final String EXTENSION_NAME = "notification";

    /** Supported GoCD Notification Extension API version. */
    public static final String EXTENSION_VERSION = "4.0";

    static final String REQ_GET_CONFIGURATION = "go.plugin-settings.get-configuration";
    static final String REQ_GET_VIEW = "go.plugin-settings.get-view";
    static final String REQ_VALIDATE_CONFIGURATION = "go.plugin-settings.validate-configuration";
    static final String REQ_SETTINGS_CHANGED = "go.plugin-settings.plugin-settings-changed";
    static final String REQ_NOTIFICATIONS_INTERESTED_IN = "notifications-interested-in";
    static final String REQ_STAGE_STATUS = "stage-status";
    static final String SERVER_REQ_GET_PLUGIN_SETTINGS = "go.processor.plugin-settings.get";

    static final String KEY_API_KEY = "api_key";
    static final String KEY_API_SECRET = "api_secret";
    static final String KEY_PROJECT_ID = "project_id";
    static final String KEY_NOTIFY_ON_STAGE_PASS = "notify_on_stage_pass";
    static final String KEY_CHECK_CONNECTIVITY = "check_connectivity";
    static final String KEY_SANDBOX_SMOKE_ON_PASS = "sandbox_smoke_on_pass";

    private static final String SETTINGS_TEMPLATE_RESOURCE = "/plugin-settings.template.html";
    private static final Pattern SAFE_CODE_PATTERN = Pattern.compile("^[A-Za-z0-9_.:-]{1,64}$");
    private static final Pattern ORDER_ID_SANITIZER = Pattern.compile("[^A-Za-z0-9_-]");
    private static final HexFormat LOWER_HEX = HexFormat.of();

    /** Parsed GoCD plugin settings snapshot. */
    public record PluginSettings(
            String apiKey,
            String apiSecret,
            String projectId,
            boolean notifyOnStagePass,
            boolean checkConnectivity,
            boolean sandboxSmokeOnPass
    ) {
        public static PluginSettings empty() {
            return new PluginSettings("", "", "", true, true, false);
        }

        public boolean hasCredentials() {
            return apiKey != null && !apiKey.isBlank() && apiSecret != null && !apiSecret.isBlank();
        }
    }

    private final Function<PluginSettings, PaymosClient> clientFactory;
    private volatile GoApplicationAccessor goApplicationAccessor;
    private final AtomicReference<PluginSettings> cachedSettings = new AtomicReference<>();

    /**
     * Default public constructor required by the GoCD server plugin loader.
     */
    public PaymosNotificationPlugin() {
        this(settings -> new PaymosClient(settings.apiKey(), settings.apiSecret()));
    }

    /**
     * Package-private constructor allowing unit tests to inject a loopback-backed {@link PaymosClient}.
     */
    PaymosNotificationPlugin(Function<PluginSettings, PaymosClient> clientFactory) {
        this.clientFactory = Objects.requireNonNull(clientFactory, "clientFactory");
    }

    @Override
    public void initializeGoApplicationAccessor(GoApplicationAccessor goApplicationAccessor) {
        this.goApplicationAccessor = goApplicationAccessor;
    }

    @Override
    public GoPluginIdentifier pluginIdentifier() {
        return new GoPluginIdentifier(EXTENSION_NAME, List.of(EXTENSION_VERSION));
    }

    @Override
    public GoPluginApiResponse handle(GoPluginApiRequest request) throws UnhandledRequestTypeException {
        if (request == null || request.requestName() == null) {
            throw new UnhandledRequestTypeException("null");
        }
        return switch (request.requestName()) {
            case REQ_GET_CONFIGURATION -> handleGetConfiguration();
            case REQ_GET_VIEW -> handleGetView();
            case REQ_VALIDATE_CONFIGURATION -> handleValidateConfiguration(request.requestBody());
            case REQ_SETTINGS_CHANGED -> handleSettingsChanged(request.requestBody());
            case REQ_NOTIFICATIONS_INTERESTED_IN -> handleNotificationsInterestedIn();
            case REQ_STAGE_STATUS -> handleStageStatus(request.requestBody());
            default -> throw new UnhandledRequestTypeException(request.requestName());
        };
    }

    private GoPluginApiResponse handleGetConfiguration() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(KEY_API_KEY, fieldMeta("Paymos API Key", "0", false, false, null));
        config.put(KEY_API_SECRET, fieldMeta("Paymos API Secret", "1", false, true, null));
        config.put(KEY_PROJECT_ID, fieldMeta("Paymos Project ID", "2", false, false, null));
        config.put(KEY_NOTIFY_ON_STAGE_PASS, fieldMeta("Notify Only on Stage Pass", "3", false, false, "true"));
        config.put(KEY_CHECK_CONNECTIVITY, fieldMeta("Verify Paymos API Connectivity (/v1/time)", "4", false, false, "true"));
        config.put(KEY_SANDBOX_SMOKE_ON_PASS, fieldMeta("Sandbox Invoice Smoke Check on Pass", "5", false, false, "false"));
        return DefaultGoPluginApiResponse.success(MiniJson.stringify(config));
    }

    private static Map<String, Object> fieldMeta(
            String displayName,
            String displayOrder,
            boolean required,
            boolean secure,
            String defaultValue
    ) {
        Map<String, Object> field = new LinkedHashMap<>();
        field.put("display-name", displayName);
        field.put("display-order", displayOrder);
        field.put("required", required);
        field.put("secure", secure);
        if (defaultValue != null) {
            field.put("default-value", defaultValue);
        }
        return field;
    }

    private GoPluginApiResponse handleGetView() {
        String template = loadSettingsTemplate();
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("template", template);
        return DefaultGoPluginApiResponse.success(MiniJson.stringify(view));
    }

    private GoPluginApiResponse handleValidateConfiguration(String requestBody) {
        List<Map<String, String>> errors = new ArrayList<>();
        if (requestBody == null || requestBody.isBlank()) {
            addValidationError(errors, KEY_API_KEY, "Validation payload is empty.");
            return DefaultGoPluginApiResponse.success(MiniJson.stringify(errors));
        }

        final Map<String, Object> root;
        try {
            root = MiniJson.parseObject(requestBody);
        } catch (MiniJson.JsonException ex) {
            addValidationError(errors, KEY_API_KEY, "Invalid JSON payload in validate-configuration request.");
            return DefaultGoPluginApiResponse.success(MiniJson.stringify(errors));
        }

        Map<String, Object> settingsNode = MiniJson.getObject(root, "plugin-settings");
        if (settingsNode == null) {
            addValidationError(errors, KEY_API_KEY, "Missing plugin-settings object in validation payload.");
            return DefaultGoPluginApiResponse.success(MiniJson.stringify(errors));
        }

        String apiKey = extractSettingValue(settingsNode, KEY_API_KEY);
        String apiSecret = extractSettingValue(settingsNode, KEY_API_SECRET);
        String projectId = extractSettingValue(settingsNode, KEY_PROJECT_ID);
        String notifyOnPassRaw = extractSettingValue(settingsNode, KEY_NOTIFY_ON_STAGE_PASS);
        String checkConnRaw = extractSettingValue(settingsNode, KEY_CHECK_CONNECTIVITY);
        String sandboxSmokeRaw = extractSettingValue(settingsNode, KEY_SANDBOX_SMOKE_ON_PASS);

        PaymosSecurity.KeyMetadata validatedKey = null;
        if (!apiKey.isEmpty()) {
            try {
                validatedKey = PaymosSecurity.classifyApiKey(apiKey);
            } catch (IllegalArgumentException ex) {
                addValidationError(errors, KEY_API_KEY, describeApiKeyValidationFailure(apiKey));
            }
            if (apiSecret.isBlank()) {
                addValidationError(errors, KEY_API_SECRET, "API secret is required when API key is configured.");
            }
        } else if (!apiSecret.isEmpty()) {
            addValidationError(errors, KEY_API_KEY, "API key is required when API secret is configured.");
            if (apiSecret.isBlank()) {
                addValidationError(errors, KEY_API_SECRET, "API secret must not be blank.");
            }
        }

        if (!apiSecret.isBlank()) {
            try {
                PaymosSecurity.validateApiSecret(apiSecret);
            } catch (IllegalArgumentException ex) {
                addValidationError(
                        errors,
                        KEY_API_SECRET,
                        "API secret must not contain control characters or exceed 256 characters."
                );
            }
        }

        if (!projectId.isEmpty()) {
            try {
                PaymosSecurity.validateProjectId(projectId);
            } catch (IllegalArgumentException ex) {
                addValidationError(
                        errors,
                        KEY_PROJECT_ID,
                        "Project ID must be 3-128 characters using only letters, digits, underscores, or hyphens."
                );
            }
        }

        validateOptionalBoolean(errors, KEY_NOTIFY_ON_STAGE_PASS, notifyOnPassRaw);
        validateOptionalBoolean(errors, KEY_CHECK_CONNECTIVITY, checkConnRaw);
        Boolean sandboxSmoke = validateOptionalBoolean(errors, KEY_SANDBOX_SMOKE_ON_PASS, sandboxSmokeRaw);

        if (Boolean.TRUE.equals(sandboxSmoke)) {
            if (apiKey.isEmpty()) {
                addValidationError(
                        errors,
                        KEY_API_KEY,
                        "Sandbox invoice smoke check requires a Sandbox Payment API key (pk_test_*)."
                );
            } else if (validatedKey != null
                    && !(validatedKey.role() == PaymosSecurity.KeyRole.PAYMENT
                    && validatedKey.environment() == PaymosSecurity.KeyEnvironment.SANDBOX)) {
                addValidationError(
                        errors,
                        KEY_SANDBOX_SMOKE_ON_PASS,
                        "Sandbox invoice smoke check is only permitted with a Sandbox Payment key (pk_test_*)."
                );
            }
            if (projectId.isEmpty()) {
                addValidationError(
                        errors,
                        KEY_PROJECT_ID,
                        "Project ID is required when Sandbox invoice smoke check is enabled."
                );
            }
        }

        return DefaultGoPluginApiResponse.success(MiniJson.stringify(errors));
    }

    private GoPluginApiResponse handleSettingsChanged(String requestBody) {
        if (requestBody == null || requestBody.isBlank()) {
            this.cachedSettings.set(PluginSettings.empty());
            return DefaultGoPluginApiResponse.success("");
        }
        try {
            Map<String, Object> flat = MiniJson.parseObject(requestBody);
            this.cachedSettings.set(parseFlatSettings(flat));
            return DefaultGoPluginApiResponse.success("");
        } catch (MiniJson.JsonException ex) {
            return DefaultGoPluginApiResponse.badRequest(
                    MiniJson.stringify(statusBody("failure", List.of("Invalid plugin-settings-changed JSON payload."))));
        }
    }

    private GoPluginApiResponse handleNotificationsInterestedIn() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("notifications", List.of(REQ_STAGE_STATUS));
        return DefaultGoPluginApiResponse.success(MiniJson.stringify(body));
    }

    private GoPluginApiResponse handleStageStatus(String requestBody) {
        if (requestBody == null || requestBody.isBlank()) {
            return stageFailure("Invalid stage-status notification payload.");
        }
        final Map<String, Object> root;
        try {
            root = MiniJson.parseObject(requestBody);
        } catch (MiniJson.JsonException ex) {
            return stageFailure("Malformed JSON in stage-status notification payload.");
        }

        Map<String, Object> pipeline = MiniJson.getObject(root, "pipeline");
        if (pipeline == null) {
            return stageFailure("Stage-status payload is missing required 'pipeline' object.");
        }
        String pipelineName = MiniJson.getString(pipeline, "name");
        Map<String, Object> stage = MiniJson.getObject(pipeline, "stage");
        if (pipelineName == null || pipelineName.isBlank() || stage == null) {
            return stageFailure("Stage-status payload is missing required pipeline name or stage object.");
        }
        String stageName = MiniJson.getString(stage, "name");
        if (stageName == null || stageName.isBlank()) {
            return stageFailure("Stage-status payload is missing required stage name.");
        }

        String pipelineCounter = readScalarString(pipeline, "counter");
        String stageCounter = readScalarString(stage, "counter");
        String stageState = nonBlankOrDefault(MiniJson.getString(stage, "state"), "Unknown");
        String stageResult = nonBlankOrDefault(MiniJson.getString(stage, "result"), "Unknown");
        String stageRef = sanitizeDisplayToken(pipelineName) + "/" + sanitizeDisplayToken(stageName);

        if ("Building".equalsIgnoreCase(stageState) || "Failing".equalsIgnoreCase(stageState)) {
            return stageSuccess(
                    "Ignored in-progress stage " + stageRef
                            + " (state=" + sanitizeDisplayToken(stageState)
                            + ", result=" + sanitizeDisplayToken(stageResult) + ")."
            );
        }

        boolean stagePassed = "Passed".equalsIgnoreCase(stageState) || "Passed".equalsIgnoreCase(stageResult);
        PluginSettings settings = resolvePluginSettings();

        if (settings.notifyOnStagePass() && !stagePassed) {
            return stageSuccess(
                    "Ignored stage " + stageRef
                            + " (state=" + sanitizeDisplayToken(stageState)
                            + ", result=" + sanitizeDisplayToken(stageResult)
                            + "); notify_on_stage_pass is enabled."
            );
        }

        if (!settings.hasCredentials()) {
            return stageSuccess(
                    "Paymos API credentials are not configured; skipped notification for " + stageRef + "."
            );
        }

        final PaymosSecurity.KeyMetadata keyMeta;
        try {
            keyMeta = PaymosSecurity.classifyApiKey(settings.apiKey());
            PaymosSecurity.validateApiSecret(settings.apiSecret());
        } catch (IllegalArgumentException ex) {
            return stageFailure("Configured Paymos API credentials are invalid; update plugin settings.");
        }

        if (!settings.checkConnectivity() && !settings.sandboxSmokeOnPass()) {
            return stageSuccess(
                    "Paymos connectivity and smoke checks are disabled; acknowledged " + stageRef + "."
            );
        }

        List<String> messages = new ArrayList<>();
        try {
            PaymosClient client = clientFactory.apply(settings);

            if (settings.checkConnectivity()) {
                PaymosClient.ServerTimeResult time = client.getTime();
                messages.add("Paymos API /v1/time reachable (server_time=" + time.serverTime()
                        + ", skew=" + time.skewSeconds() + "s, env="
                        + keyMeta.environment().name().toLowerCase(Locale.ROOT)
                        + ", key=" + keyMeta.maskedKey() + ").");
            }

            if (settings.sandboxSmokeOnPass()) {
                if (!stagePassed) {
                    messages.add("Skipped Paymos Sandbox invoice smoke check because stage did not pass.");
                } else {
                    if (keyMeta.role() != PaymosSecurity.KeyRole.PAYMENT
                            || keyMeta.environment() != PaymosSecurity.KeyEnvironment.SANDBOX) {
                        return stageFailure(
                                "Sandbox invoice smoke check requires a Sandbox Payment API key (pk_test_*).");
                    }
                    final String projectId;
                    try {
                        projectId = PaymosSecurity.validateProjectId(settings.projectId());
                    } catch (IllegalArgumentException ex) {
                        return stageFailure(
                                "Sandbox invoice smoke check requires a valid Paymos project_id.");
                    }

                    String externalOrderId = buildSmokeExternalOrderId(
                            pipelineName, pipelineCounter, stageName, stageCounter);
                    PaymosClient.ApiResponse created = client.createInvoice(
                            new PaymosClient.CreateInvoiceRequest(projectId, "1.00", "USD", externalOrderId));

                    String invoiceId = null;
                    if (created.parsedJson() instanceof Map<?, ?> createdMap) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> invoiceObj = (Map<String, Object>) createdMap;
                        if (Boolean.FALSE.equals(MiniJson.getBoolean(invoiceObj, "is_test"))) {
                            return stageFailure(
                                    "Paymos Sandbox smoke check aborted: API returned non-test invoice.");
                        }
                        invoiceId = MiniJson.getString(invoiceObj, "invoice_id");
                    }
                    if (invoiceId == null || invoiceId.isBlank()) {
                        return stageFailure("Paymos Sandbox invoice creation response omitted invoice_id.");
                    }
                    try {
                        PaymosSecurity.validateResourceId(invoiceId, "Invoice ID");
                    } catch (IllegalArgumentException ex) {
                        return stageFailure("Paymos Sandbox invoice creation response contained an invalid invoice_id.");
                    }

                    client.cancelInvoice(invoiceId, "GoCD stage-pass smoke verification");
                    messages.add("Paymos Sandbox smoke invoice created and cancelled (invoice_id="
                            + sanitizeDisplayToken(invoiceId) + ").");
                }
            }

            if (messages.isEmpty()) {
                messages.add("Processed GoCD stage-status notification for " + stageRef + ".");
            }
            return stageSuccess(messages);
        } catch (PaymosClient.PaymosClientException ex) {
            return stageFailure(safeClientFailureMessage(ex));
        } catch (RuntimeException ex) {
            return stageFailure("Paymos notification plugin failed to process stage-status event.");
        }
    }

    private PluginSettings resolvePluginSettings() {
        PluginSettings local = this.cachedSettings.get();
        if (local != null) {
            return local;
        }
        GoApplicationAccessor accessor = this.goApplicationAccessor;
        if (accessor == null) {
            return PluginSettings.empty();
        }
        try {
            DefaultGoApiRequest serverReq = new DefaultGoApiRequest(
                    SERVER_REQ_GET_PLUGIN_SETTINGS, "1.0", pluginIdentifier());
            Map<String, Object> reqPayload = new LinkedHashMap<>();
            reqPayload.put("plugin-id", PLUGIN_ID);
            serverReq.setRequestBody(MiniJson.stringify(reqPayload));

            GoApiResponse response = accessor.submit(serverReq);
            if (response != null
                    && response.responseCode() == DefaultGoPluginApiResponse.SUCCESS_RESPONSE_CODE
                    && response.responseBody() != null
                    && !response.responseBody().isBlank()) {
                Map<String, Object> flat = MiniJson.parseObject(response.responseBody());
                PluginSettings loaded = parseFlatSettings(flat);
                if (!this.cachedSettings.compareAndSet(null, loaded)) {
                    PluginSettings latest = this.cachedSettings.get();
                    return latest != null ? latest : loaded;
                }
                return loaded;
            }
        } catch (RuntimeException ignored) {
            // Fall back safely to empty settings when GoCD has not configured the plugin yet
        }
        PluginSettings concurrent = this.cachedSettings.get();
        return concurrent != null ? concurrent : PluginSettings.empty();
    }

    private static PluginSettings parseFlatSettings(Map<String, Object> flat) {
        String apiKey = readScalarString(flat, KEY_API_KEY);
        String apiSecret = readScalarString(flat, KEY_API_SECRET);
        String projectId = readScalarString(flat, KEY_PROJECT_ID);
        boolean notifyOnPass = parseBooleanOrDefault(readScalarString(flat, KEY_NOTIFY_ON_STAGE_PASS), true);
        boolean checkConnectivity = parseBooleanOrDefault(readScalarString(flat, KEY_CHECK_CONNECTIVITY), true);
        boolean sandboxSmoke = parseBooleanOrDefault(readScalarString(flat, KEY_SANDBOX_SMOKE_ON_PASS), false);
        return new PluginSettings(apiKey, apiSecret, projectId, notifyOnPass, checkConnectivity, sandboxSmoke);
    }

    private static String extractSettingValue(Map<String, Object> settingsNode, String key) {
        Object entry = settingsNode.get(key);
        if (entry instanceof Map<?, ?> map) {
            Object val = map.get("value");
            return val == null ? "" : String.valueOf(val);
        }
        if (entry instanceof String s) {
            return s;
        }
        return "";
    }

    private static Boolean validateOptionalBoolean(
            List<Map<String, String>> errors,
            String key,
            String rawValue
    ) {
        if (rawValue == null || rawValue.isEmpty()) {
            return null;
        }
        if ("true".equalsIgnoreCase(rawValue)) {
            return Boolean.TRUE;
        }
        if ("false".equalsIgnoreCase(rawValue)) {
            return Boolean.FALSE;
        }
        addValidationError(errors, key, "Value must be 'true' or 'false'.");
        return null;
    }

    private static boolean parseBooleanOrDefault(String raw, boolean defaultValue) {
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        if ("true".equalsIgnoreCase(raw.trim())) {
            return true;
        }
        if ("false".equalsIgnoreCase(raw.trim())) {
            return false;
        }
        return defaultValue;
    }

    private static String describeApiKeyValidationFailure(String apiKey) {
        if (apiKey.length() > 256) {
            return "API key exceeds maximum allowed length (256 characters).";
        }
        for (int i = 0; i < apiKey.length(); i++) {
            char c = apiKey.charAt(i);
            if (c <= 0x20 || c == 0x7F || Character.isWhitespace(c)) {
                return "API key must not contain whitespace or control characters.";
            }
        }
        if (apiKey.startsWith("wgt_")) {
            return "Widget keys (wgt_*) cannot sign Merchant API requests. Use pk_live_*, pk_test_*, rk_live_*, or rk_test_*.";
        }
        if (apiKey.startsWith("pk_live_") || apiKey.startsWith("pk_test_")
                || apiKey.startsWith("rk_live_") || apiKey.startsWith("rk_test_")) {
            return "API key suffix must be non-empty and contain only ASCII letters, digits, underscores, or hyphens.";
        }
        return "API key must start with pk_live_, pk_test_, rk_live_, or rk_test_ and include an ASCII alphanumeric, underscore, or hyphen suffix.";
    }

    private static void addValidationError(List<Map<String, String>> errors, String key, String message) {
        Map<String, String> err = new LinkedHashMap<>();
        err.put("key", key);
        err.put("message", message);
        errors.add(err);
    }

    private static String safeClientFailureMessage(PaymosClient.PaymosClientException ex) {
        int status = ex.statusCode();
        if (status > 0) {
            PaymosClient.ProblemDetails problem = ex.problemDetails();
            String code = (problem != null && problem.code() != null
                    && SAFE_CODE_PATTERN.matcher(problem.code()).matches())
                    ? problem.code()
                    : null;
            if (code != null) {
                return "Paymos API request failed with HTTP " + status + " (code=" + code + ").";
            }
            return "Paymos API request failed with HTTP " + status + ".";
        }
        return "Paymos API request failed due to a network, TLS, or timeout error.";
    }

    static String buildSmokeExternalOrderId(
            String pipelineName,
            String pipelineCounter,
            String stageName,
            String stageCounter
    ) {
        String raw = "gocd-" + pipelineName
                + (pipelineCounter.isEmpty() ? "" : "-" + pipelineCounter)
                + "-" + stageName
                + (stageCounter.isEmpty() ? "" : "-" + stageCounter);
        String clean = ORDER_ID_SANITIZER.matcher(raw).replaceAll("_");
        if (clean.length() <= 96) {
            return clean;
        }
        String hashHex = sha256Hex(pipelineName + "\0" + pipelineCounter + "\0" + stageName + "\0" + stageCounter);
        return clean.substring(0, 79) + "_" + hashHex.substring(0, 16);
    }

    private static String sha256Hex(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            return LOWER_HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
        }
    }

    private static String readScalarString(Map<String, Object> map, String key) {
        if (map == null) {
            return "";
        }
        Object value = map.get(key);
        if (value instanceof String s) {
            return s;
        }
        if (value instanceof Number || value instanceof Boolean) {
            return String.valueOf(value);
        }
        return "";
    }

    private static String nonBlankOrDefault(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value;
    }

    private static String sanitizeDisplayToken(String value) {
        if (value == null || value.isBlank()) {
            return "unknown";
        }
        StringBuilder sb = new StringBuilder(Math.min(value.length(), 80));
        for (int i = 0; i < value.length() && sb.length() < 80; i++) {
            char c = value.charAt(i);
            if (c >= 0x20 && c < 0x7F) {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "unknown" : sb.toString();
    }

    private static GoPluginApiResponse stageSuccess(String message) {
        return stageSuccess(List.of(message));
    }

    private static GoPluginApiResponse stageSuccess(List<String> messages) {
        return DefaultGoPluginApiResponse.success(MiniJson.stringify(statusBody("success", messages)));
    }

    private static GoPluginApiResponse stageFailure(String message) {
        return DefaultGoPluginApiResponse.success(MiniJson.stringify(statusBody("failure", List.of(message))));
    }

    private static Map<String, Object> statusBody(String status, List<String> messages) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", status);
        body.put("messages", messages);
        return body;
    }

    private static String loadSettingsTemplate() {
        try (InputStream in = PaymosNotificationPlugin.class.getResourceAsStream(SETTINGS_TEMPLATE_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Missing plugin settings template resource.");
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to read plugin settings template resource.", ex);
        }
    }
}
