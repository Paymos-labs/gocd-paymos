# Paymos Crypto Payments Notification Plugin for GoCD

Official GoCD Notification Plugin (Extension v4.0, `io.paymos:gocd-paymos`) for [Paymos](https://paymos.io), a custodial crypto payment processor accepting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (**11 withdrawal networks**; `NEAR` and `SUI` are deposit-only).

Built with **Java 17** and **zero third-party runtime dependencies** (`cd.go.plugin:go-plugin-api` is `provided` by the GoCD Server at runtime).

## Features

- **GoCD Notification Extension v4.0 (`io.paymos.gocd.notification`)**
  - Registers interest in `stage-status` notifications (`notifications-interested-in`).
  - Exposes GoCD plugin settings UI (`go.plugin-settings.get-configuration`, `go.plugin-settings.get-view`), strict server-side configuration validation (`go.plugin-settings.validate-configuration`), live settings sync (`go.plugin-settings.plugin-settings-changed`), and server fallback lookup (`go.processor.plugin-settings.get`).
  - Runs signed Paymos Merchant API connectivity verification (`GET /v1/time`) against `https://api.paymos.io` when pipeline stages complete.
  - Optional Sandbox smoke check (`sandbox_smoke_on_pass`): creates and immediately cancels a Sandbox test invoice (`POST /v1/invoices` + `POST /v1/invoices/{id}/cancel`) on stage pass — strictly restricted to Sandbox Payment keys (`pk_test_*`) and a configured `project_id` so CI smoke checks can never run against Production keys.
  - Never leaks `api_secret`, raw `Authorization` headers, or raw exception internals in validation errors or GoCD notification responses.
- **Reusable Zero-Dependency Core Library (`io.paymos.gocd.*`)**
  - `PaymosSigner`: canonical `HMAC-SHA256` request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}`, `X-Request-Timestamp`), deterministic RFC 3986 query sorting, and empty-string `""` body hash for bodyless requests.
  - `PaymosClient`: locked to `https://api.paymos.io` with strict TLSv1.3/TLSv1.2, `HttpClient.Redirect.NEVER`, bounded response size (2 MiB), RFC 9457 `ProblemDetails` parsing, checkout `payment_url` allowlist validation (`https://paymos.io` / `*.paymos.io`), and support for `GET /v1/time`, `POST /v1/invoices`, `GET /v1/invoices`, `GET /v1/invoices/{id}`, `POST /v1/invoices/{id}/cancel`, and `GET /v1/balances`.
  - `WebhookVerifier`: pure-Java constant-time (`MessageDigest.isEqual`) verifier for `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`, signed payload `{t}.{raw_utf8_body}`) with dual-`v1=` header rotation, multi-secret rotation, and replay protection.
  - `MiniJson`: strict RFC 8259 JSON parser and serializer with nesting depth and token bounds.

## Compatibility

- **GoCD Server:** 24.1.0+ (Notification Extension v4.0)
- **Java Runtime:** Java 17+ (tested on Temurin JDK 17 and JDK 21)
- **Third-Party Runtime Dependencies:** None (zero bundled jars)

## Installation

1. Download `gocd-paymos-1.0.0.jar` from GitHub Releases or build it from source (see below).
2. Copy the JAR into your GoCD Server external plugins directory (typically `/var/lib/go-server/plugins/external/` or `plugins/external/` inside the GoCD Server installation).
3. Restart the GoCD Server.
4. Open **Admin -> Plugins** in GoCD, locate **Paymos Crypto Payments Notification Plugin**, and configure the plugin settings.

## Plugin Settings

| Key | Secure | Default | Description |
| --- | --- | --- | --- |
| `api_key` | No | *(empty)* | Paymos Merchant API key (`pk_live_*` / `pk_test_*` for Payment operations, `rk_live_*` / `rk_test_*` for Payout operations). Both Production and Sandbox use the single shared host `https://api.paymos.io`. |
| `api_secret` | **Yes** | *(empty)* | Paymos Merchant API signing secret. Required whenever `api_key` is configured; encrypted by GoCD and rendered as a password input. |
| `project_id` | No | *(empty)* | Paymos Project ID (`prj_...`). Optional for `GET /v1/time` connectivity checks; required when `sandbox_smoke_on_pass` is `true`. |
| `notify_on_stage_pass` | No | `true` | When `true`, only passed stages trigger Paymos checks (`Building`, `Failed`, and `Cancelled` stages are acknowledged without outbound API calls). |
| `check_connectivity` | No | `true` | Runs a signed `GET /v1/time` check against `https://api.paymos.io` and reports server time and clock skew. |
| `sandbox_smoke_on_pass` | No | `false` | When `true`, creates and immediately cancels a `$1.00 USD` Sandbox invoice on stage pass. Strictly requires a `pk_test_*` key and `project_id`. |

## Build & Verify

```bash
mvn -B -ntp verify
```

Outputs:
- Installable GoCD plugin JAR: `target/gocd-paymos-1.0.0.jar` (contains `plugin.xml`, `plugin-settings.template.html`, and `io.paymos.gocd.*` classes only)
- Sources and Javadoc JARs in `target/`
- JUnit 5 test suite covering all **20/20** canonical Paymos SDK conformance vectors (`src/test/resources/contract.json`), loopback `HttpServer` API client tests, webhook verifier tests, JSON parser tests, and full GoCD Notification Extension v4.0 lifecycle tests.

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset:

- **Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Invoicing:** 45 ISO 4217 fiat currencies or crypto.
- **Pricing:** 1.0% standard incoming processing fee (down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed network fee only).

## Documentation

- [Paymos Overview](https://paymos.io/docs/overview)
- [Verify Webhooks](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)

## License

MIT — see [LICENSE](LICENSE).
