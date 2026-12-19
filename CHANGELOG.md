# Changelog

All notable changes to `org.vaadin.addons.paymos:paymos-flow` are documented in this file.

## [1.0.0] - 2026-12-19

### Added
- Server-only Java 17 Vaadin Flow 24 components (`PaymosCheckoutButton`, `PaymosAcceptedAssetsBadge`, `PaymosCheckoutDialog`, `PaymosTheme`) with strict Hosted Checkout URL allowlisting (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), DOM-safe `setText` rendering, and zero client-side JavaScript or external requests.
- `PaymosCatalog` covering the 4 supported stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2dp) strictly separate from gold-backed `XAUT` (6dp), 13 mainnet invoice deposit networks, 11 Payment Channel and withdrawal networks (`NEAR` and `SUI` deposit-only), 45 ISO 4217 fiat currencies with exact minor units, 9 canonical `InvoiceStatus` values, and 18 canonical webhook event types.
- `PaymosSigner` implementing canonical HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}`, `X-Request-Timestamp`), RFC 3986 encode-before-sort query canonicalization, empty-body `""` hashing, and strict `pk_*`/`rk_*` + `sk_*` environment-matched credential validation.
- `PaymosWebhookVerifier` implementing fail-closed constant-time `X-Webhook-Signature` verification with primary and optional previous `whsec_*` secret rotation, `0..86400s` replay tolerance, 1 MiB payload cap, and strict header-map alias rejection.
- `PaymosProblemDetails` and `PaymosRedactor` implementing RFC 9457 Problem Details (preserving top-level `detail` and full `errors` list without promoting individual field validation errors) and O(N) fail-closed secret redaction across raw, multi-pass percent-encoded, and JSON Unicode-escaped forms with safe truncation.
- `PaymosServerTimeClient` for unsigned `GET https://api.paymos.io/v1/time` synchronization over JDK 17 `HttpClient` (`Redirect.NEVER`, TLS 1.2+, bounded response size, strict `server_time` bounds).
- Vaadin Directory `-Pdirectory` Maven packaging profile producing `target/paymos-flow-1.0.0.zip`.
