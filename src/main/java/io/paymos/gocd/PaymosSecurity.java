package io.paymos.gocd;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Security validation, API key classification, checkout URL allowlisting, and secret redaction helpers.
 */
public final class PaymosSecurity {

    private static final int MAX_KEY_LENGTH = 256;
    private static final int MAX_URL_LENGTH = 2048;
    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("^(?:pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9_-]+$");
    private static final Pattern PROJECT_ID_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{3,128}$");
    private static final Pattern RESOURCE_ID_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{1,128}$");
    private static final Pattern AUTH_HEADER_REDACT =
            Pattern.compile("HMAC-SHA256\\s+[^\\s,;\"]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern SECRET_TOKEN_REDACT =
            Pattern.compile("(?:sk_live_|sk_test_|rs_live_|rs_test_|whsec_)[A-Za-z0-9_\\-]{4,}");

    private PaymosSecurity() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        PAYMENT,
        PAYOUT
    }

    /** Paymos environment determined purely by API key prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        LIVE,
        SANDBOX
    }

    /** Validated metadata parsed from a Paymos Merchant API key. */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
    }

    /**
     * Validates and classifies a Paymos Merchant API key ({@code pk_live_*}, {@code pk_test_*},
     * {@code rk_live_*}, {@code rk_test_*}). Explicitly rejects widget public keys ({@code wgt_*})
     * and keys containing whitespace or control characters.
     *
     * @param apiKey Merchant API key
     * @return key role, environment, and masked display value
     * @throws IllegalArgumentException if invalid
     */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_KEY_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)) {
            throw new IllegalArgumentException("API key must not contain whitespace or control characters.");
        }
        if (apiKey.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests. "
                            + "Use pk_live_*, pk_test_*, rk_live_*, or rk_test_*.");
        }
        if (!API_KEY_PATTERN.matcher(apiKey).matches()) {
            throw new IllegalArgumentException(
                    "API key must start with pk_live_, pk_test_, rk_live_, or rk_test_ followed by ASCII alphanumeric, underscore, or hyphen characters.");
        }
        if (apiKey.startsWith("pk_live_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("pk_test_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_live_")) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.SANDBOX, maskKey(apiKey));
    }

    /**
     * Validates a Paymos Merchant API signing secret without echoing its contents.
     *
     * @param apiSecret Merchant API signing secret
     * @throws IllegalArgumentException if blank, overlong, or containing ASCII control characters
     */
    public static void validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isBlank()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_KEY_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        if (containsControlChar(apiSecret)) {
            throw new IllegalArgumentException("API secret must not contain control characters.");
        }
    }

    /**
     * Validates a Paymos project identifier ({@code prj_...} or alphanumeric/hyphen/underscore token).
     *
     * @param projectId candidate project identifier
     * @return trimmed project identifier
     * @throws IllegalArgumentException if malformed
     */
    public static String validateProjectId(String projectId) {
        if (projectId == null || projectId.isBlank()) {
            throw new IllegalArgumentException("Project ID is required.");
        }
        String trimmed = projectId.trim();
        if (!PROJECT_ID_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    "Project ID must be 3-128 characters containing only letters, digits, underscores, or hyphens.");
        }
        return trimmed;
    }

    /**
     * Validates a Paymos API resource identifier (e.g. invoice ID) against {@code ^[A-Za-z0-9_-]{1,128}$}.
     *
     * @param value candidate identifier
     * @param label field label for error reporting
     * @return validated identifier
     * @throws IllegalArgumentException if null, blank, or containing path/control/invalid characters
     */
    public static String validateResourceId(String value, String label) {
        if (value == null || !RESOURCE_ID_PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException(
                    label + " must be 1-128 ASCII alphanumeric, underscore, or hyphen characters.");
        }
        return value;
    }

    /**
     * Returns a masked display representation of an API key suitable for logs and status messages.
     */
    public static String maskKey(String key) {
        if (key == null || key.isBlank()) {
            return "(empty)";
        }
        if (key.length() <= 12) {
            int prefixLen = Math.min(4, key.length());
            return key.substring(0, prefixLen) + "****";
        }
        return key.substring(0, 8) + "..." + key.substring(key.length() - 4);
    }

    /**
     * Scrubs active secrets, signed {@code HMAC-SHA256} headers, and known Paymos secret token prefixes.
     *
     * @param text text to sanitize
     * @param activeSecrets optional active secrets to redact verbatim
     * @return redacted text (or empty string when {@code text} is null)
     */
    public static String redactSecrets(String text, String... activeSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = text;
        if (activeSecrets != null) {
            for (String secret : activeSecrets) {
                if (secret != null && !secret.isEmpty()) {
                    sanitized = sanitized.replace(secret, "[REDACTED]");
                    String jsonEscaped = jsonEscapedContent(secret);
                    if (jsonEscaped != null && !jsonEscaped.equals(secret)) {
                        sanitized = sanitized.replace(jsonEscaped, "[REDACTED]");
                    }
                }
            }
        }
        sanitized = AUTH_HEADER_REDACT.matcher(sanitized).replaceAll("HMAC-SHA256 [REDACTED]");
        sanitized = SECRET_TOKEN_REDACT.matcher(sanitized).replaceAll("[REDACTED]");
        return sanitized;
    }

    private static String jsonEscapedContent(String raw) {
        try {
            String quoted = MiniJson.stringify(raw);
            return quoted.length() >= 2 ? quoted.substring(1, quoted.length() - 1) : null;
        } catch (MiniJson.JsonException ignored) {
            return null;
        }
    }

    /**
     * Strictly validates a hosted checkout {@code payment_url} returned by the Paymos Merchant API.
     *
     * @param url candidate checkout URL
     * @return validated HTTPS {@link URI} on {@code paymos.io} or {@code *.paymos.io}
     * @throws IllegalArgumentException if unsafe or malformed
     */
    public static URI validateCheckoutUrl(String url) {
        if (url == null || url.isEmpty()) {
            throw new IllegalArgumentException("Checkout payment_url must not be empty.");
        }
        if (url.length() > MAX_URL_LENGTH || containsDisallowedAsciiUrlChar(url) || url.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("Checkout payment_url contains disallowed characters.");
        }
        final URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout payment_url is not a valid URI.");
        }
        if (!uri.isAbsolute() || uri.getScheme() == null || !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Checkout payment_url must use https://.");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("Checkout payment_url must not contain credentials.");
        }
        String rawAuthority = uri.getRawAuthority();
        if (uri.getPort() != -1 || (rawAuthority != null && rawAuthority.indexOf(':') >= 0)) {
            throw new IllegalArgumentException("Checkout payment_url must not specify an explicit port.");
        }
        String host = uri.getHost();
        if (host == null || !isAllowedPaymosHost(host)) {
            throw new IllegalArgumentException(
                    "Checkout payment_url host must be paymos.io or a *.paymos.io subdomain.");
        }
        String rawPath = uri.getRawPath();
        if (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath)) {
            throw new IllegalArgumentException("Checkout payment_url must include a checkout path.");
        }
        checkNoPathTraversal(rawPath);
        if (uri.getRawQuery() != null && containsDisallowedPercentEncoding(uri.getRawQuery())) {
            throw new IllegalArgumentException("Checkout payment_url query contains disallowed characters.");
        }
        if (uri.getRawFragment() != null && containsDisallowedPercentEncoding(uri.getRawFragment())) {
            throw new IllegalArgumentException("Checkout payment_url fragment contains disallowed characters.");
        }
        return uri;
    }

    /**
     * Validates a loopback HTTP test origin (used strictly for package-private tests).
     */
    static String validateLoopbackBaseUrl(String baseUrl) {
        if (baseUrl == null || baseUrl.isEmpty() || baseUrl.length() > MAX_URL_LENGTH
                || containsWhitespaceOrControl(baseUrl) || baseUrl.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("Invalid loopback test base URL.");
        }
        final URI uri = URI.create(baseUrl);
        if (!uri.isAbsolute() || uri.getHost() == null
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("Loopback test base URL must be a plain origin.");
        }
        String rawPath = uri.getRawPath();
        if (rawPath != null && !rawPath.isEmpty() && !"/".equals(rawPath)) {
            throw new IllegalArgumentException("Loopback test base URL must not contain a path.");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        boolean isLoopback = "localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
        if (!isLoopback || (!"http".equals(scheme) && !"https".equals(scheme))) {
            throw new IllegalArgumentException("Test override base URL must be a loopback origin.");
        }
        return baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
    }

    private static boolean isAllowedPaymosHost(String host) {
        String lower = host.toLowerCase(Locale.ROOT);
        if (lower.startsWith(".") || lower.endsWith(".") || lower.contains("..")) {
            return false;
        }
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
            if (!ok) {
                return false;
            }
        }
        for (String label : lower.split("\\.", -1)) {
            if (label.isEmpty() || label.startsWith("-") || label.endsWith("-")) {
                return false;
            }
        }
        return "paymos.io".equals(lower) || lower.endsWith(".paymos.io");
    }

    private static void checkNoPathTraversal(String rawPath) {
        if (rawPath.contains("//")) {
            throw new IllegalArgumentException("Checkout payment_url path must not contain empty segments.");
        }
        if (containsDisallowedPercentEncoding(rawPath)) {
            throw new IllegalArgumentException("Checkout payment_url path contains disallowed percent-encoding.");
        }
        String lowerRaw = rawPath.toLowerCase(Locale.ROOT);
        if (lowerRaw.contains("%2e") || lowerRaw.contains("%2f")) {
            throw new IllegalArgumentException("Checkout payment_url path contains encoded dots or slashes.");
        }
        validatePathSegments(rawPath);
        final String decoded;
        try {
            decoded = URLDecoder.decode(rawPath.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout payment_url path contains malformed percent-encoding.");
        }
        if (decoded.indexOf('\\') >= 0 || containsControlChar(decoded) || decoded.contains("//")) {
            throw new IllegalArgumentException("Checkout payment_url decoded path contains disallowed characters.");
        }
        validatePathSegments(decoded);
    }

    private static void validatePathSegments(String path) {
        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                throw new IllegalArgumentException("Checkout payment_url path must not contain traversal segments.");
            }
        }
    }

    private static boolean containsDisallowedPercentEncoding(String raw) {
        for (int i = 0; i < raw.length(); i++) {
            if (raw.charAt(i) != '%') {
                continue;
            }
            if (i + 2 >= raw.length()) {
                return true;
            }
            int hi = asciiHexDigit(raw.charAt(i + 1));
            int lo = asciiHexDigit(raw.charAt(i + 2));
            if (hi < 0 || lo < 0) {
                return true;
            }
            int decodedByte = (hi << 4) | lo;
            if (decodedByte <= 0x1F || decodedByte == 0x7F || decodedByte == '%' || decodedByte == '\\') {
                return true;
            }
            i += 2;
        }
        return false;
    }

    private static int asciiHexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    private static boolean containsWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x20 || c == 0x7F || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsDisallowedAsciiUrlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x21 || c >= 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                return true;
            }
        }
        return false;
    }
}
