# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io**. Do not open public GitHub issues for undisclosed vulnerabilities.

Include as much detail as possible (affected class/method, reproduction steps, and expected vs. observed behavior). We acknowledge security reports promptly and coordinate disclosure once a fix is verified.

## Security Architecture Notes

- **No secrets in Vaadin UI state:** Never pass `pk_*`, `rk_*`, `sk_*`, or `whsec_*` credentials into Vaadin components, session attributes, or client-visible text. `PaymosCheckoutButton` and `PaymosCheckoutDialog` actively reject embedded credential prefixes in labels, references, and URLs.
- **Strict Hosted Checkout allowlist:** `PaymosCheckoutUrl.validate(String)` allows only exact lowercase `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` URLs and rejects queries, fragments, percent-encoding, traversal segments, explicit ports, trailing host dots, userinfo, and non-HTTPS schemes.
- **Single API origin:** Production and Sandbox share `https://api.paymos.io`; `PaymosServerTimeClient` sends unsigned `GET /v1/time` requests with redirects disabled (`Redirect.NEVER`), TLS 1.2+ with HTTPS hostname verification, and bounded streaming reads.
- **Constant-time webhook verification:** `PaymosWebhookVerifier` evaluates every `(secret, v1)` pair with `MessageDigest.isEqual` without early exit, enforces `X-Webhook-Signature` strictly, rejects non-canonical header aliases, and bounds replay tolerance to `0..86400` seconds.
- **RFC 9457 error safety:** Use `PaymosProblemDetails` with `PaymosProblemDetails.responseHeaders()` (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) and never echo raw exception messages in HTTP responses.
