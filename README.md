# Paymos Crypto Payments for Vaadin Flow

Official server-only Java 17 add-on (`org.vaadin.addons.paymos:paymos-flow:1.0.0`) for integrating [Paymos](https://paymos.io/) custodial crypto payments into Vaadin Flow 24 applications — with zero third-party runtime dependencies beyond Vaadin Flow 24.

## Overview

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or KYB gating Sandbox or Production at sign-up:

- **Supported settlement assets (5):**
  - **4 stablecoins (2 invoice decimal places):** `USDT`, `USDC`, `USD1`, `DAI`
  - **1 gold-backed asset (6 invoice decimal places):** `XAUT` (kept strictly separate from stablecoins)
- **Supported mainnet networks:**
  - **13 invoice deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
  - **11 Payment Channel and withdrawal networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `PLASMA` (`NEAR` and `SUI` are deposit-only)
- **45 ISO 4217 fiat invoicing currencies** with exact minor-unit validation (`0` decimals for `JPY`, `KRW`, `VND`, `CLP`; `3` decimals for `BHD`, `KWD`; `2` decimals for the remaining 39 currencies)
- **Transparent fees:** `1.0%` standard incoming processing fee (`0.3%` on request for high-volume merchants) and `0%` Paymos withdrawal commission (disclosed subsidised network fee only) — see [Pricing](https://paymos.io/pricing)

## Features

- **Vaadin Flow 24 server-only UI components** (zero client-side JS, zero `innerHTML`, zero `executeJs`, zero secrets stored in Vaadin UI/session state):
  - `PaymosCheckoutButton` (`Composite<Anchor>`): strictly allowlists Hosted Checkout URLs (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), always sets `rel="noopener noreferrer"` and optional `target="_blank"`, displays validated amounts/currencies, supports `PaymosTheme.LIGHT` / `PaymosTheme.DARK`, and custom ARIA labels.
  - `PaymosAcceptedAssetsBadge` (`Composite<Div>`): accessible, zero-external-request badge listing the 4 stablecoins separately from gold-backed `XAUT` and supported mainnet networks.
  - `PaymosCheckoutDialog` (`Dialog`): confirmation modal showing validated amount, currency, live status badge for all 9 canonical `InvoiceStatus` values, accepted assets badge, and an embedded `PaymosCheckoutButton`.
- **Canonical Paymos Merchant API v1 primitives** (zero external runtime libraries):
  - `PaymosSigner`: `Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp` signer, RFC 3986 encode-before-sort query canonicalizer, empty-body `""` hash (never `sha256("")`), and strict credential pairing (`pk_live_*`/`rk_live_*` with `sk_live_*`, `pk_test_*`/`rk_test_*` with `sk_test_*`) targeting the single shared host `https://api.paymos.io`.
  - `PaymosWebhookVerifier`: fail-closed constant-time (`MessageDigest.isEqual`) `X-Webhook-Signature` verifier (`t={unix},v1={64-lower-hex}`), supporting primary + optional rotated previous `whsec_*` secrets, replay tolerance `0..86400s`, bounded payload cap (1 MiB), and strict header-map alias rejection.
  - `PaymosProblemDetails` & `PaymosRedactor`: RFC 9457 Problem Details parser/serializer (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, preserving top-level `detail` and full `errors` list without promoting the first field validation error) and linear-time O(N) fail-closed redactor across raw, multi-pass percent-encoded, and JSON Unicode-escaped forms without splitting `[REDACTED]` or UTF-16 surrogate pairs.
  - `PaymosServerTimeClient`: unsigned `GET https://api.paymos.io/v1/time` client on JDK 17 `HttpClient` (`Redirect.NEVER`, TLS 1.2+, bounded response size, zero auth headers, strict `server_time` bounds).

## Installation

Add the Vaadin Add-ons repository and dependency to your Vaadin Flow 24 `pom.xml`:

```xml
<repositories>
    <repository>
        <id>vaadin-addons</id>
        <url>https://maven.vaadin.com/vaadin-addons</url>
    </repository>
</repositories>

<dependencies>
    <dependency>
        <groupId>org.vaadin.addons.paymos</groupId>
        <artifactId>paymos-flow</artifactId>
        <version>1.0.0</version>
    </dependency>
</dependencies>
```

Requires Java 17+ and Vaadin Flow 24+.

## Quick Start

### 1. Render a Validated Hosted Checkout Button and Modal Dialog

Create your invoice on the server using your Payment API key (`pk_live_*` or `pk_test_*` paired with `sk_live_*` or `sk_test_*`) and pass only the returned `payment_url`, amount, currency, and status to your Vaadin view — never store API keys or secrets in Vaadin UI state:

```java
import org.vaadin.addons.paymos.PaymosAcceptedAssetsBadge;
import org.vaadin.addons.paymos.PaymosCatalog;
import org.vaadin.addons.paymos.PaymosCheckoutButton;
import org.vaadin.addons.paymos.PaymosCheckoutDialog;
import org.vaadin.addons.paymos.PaymosTheme;

PaymosCheckoutButton payButton = new PaymosCheckoutButton(
        "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
        "Pay with crypto",
        "47.00",
        "USD"
)
        .setTheme(PaymosTheme.LIGHT)
        .setOpenInNewTab(true);

PaymosAcceptedAssetsBadge assetsBadge = new PaymosAcceptedAssetsBadge(PaymosTheme.LIGHT);

PaymosCheckoutDialog dialog = new PaymosCheckoutDialog(
        "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
        "47.00",
        "USD",
        PaymosCatalog.InvoiceStatus.AWAITING_CLIENT
).setInvoiceReference("Order #1042");
```

### 2. Sign Authenticated Paymos Merchant API v1 Requests

Production and Sandbox share the single API origin `https://api.paymos.io`; the key prefix selects the environment (`pk_live_*`/`rk_live_*` + `sk_live_*` for Production, `pk_test_*`/`rk_test_*` + `sk_test_*` for Sandbox):

```java
import java.time.Instant;
import java.util.Map;
import org.vaadin.addons.paymos.PaymosSigner;

PaymosSigner.SignedRequest signed = PaymosSigner.signRequest(
        System.getenv("PAYMOS_API_KEY"),
        System.getenv("PAYMOS_API_SECRET"),
        "POST",
        "/v1/invoices",
        Map.of(),
        "{\"project_id\":\"prj_1\",\"amount\":\"47.00\",\"currency\":\"USD\",\"external_order_id\":\"order-1042\"}",
        Instant.now().getEpochSecond()
);
// Attach signed.headers(): Authorization and X-Request-Timestamp
```

### 3. Verify Incoming Paymos Webhooks

Read the exact raw UTF-8 request body bytes and verify the `X-Webhook-Signature` header in constant time before parsing or updating order state:

```java
import java.time.Instant;
import org.vaadin.addons.paymos.PaymosCatalog;
import org.vaadin.addons.paymos.PaymosProblemDetails;
import org.vaadin.addons.paymos.PaymosWebhookVerifier;

PaymosWebhookVerifier.VerificationResult verification = PaymosWebhookVerifier.verifyAndParseEnvelope(
        System.getenv("PAYMOS_WEBHOOK_SECRET"),
        System.getenv("PAYMOS_WEBHOOK_SECRET_PREVIOUS"), // nullable during secret rotation
        signatureHeader,
        rawRequestBodyUtf8,
        Instant.now().getEpochSecond(),
        PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
);

if (!verification.valid()) {
    PaymosProblemDetails problem = PaymosProblemDetails.localError(
            401,
            "authentication",
            "Webhook Verification Failed",
            "Invalid or expired X-Webhook-Signature header."
    );
    // Emit HTTP 401 with PaymosProblemDetails.responseHeaders() and problem.toJson()
}
```

### 4. Check Server Clock Skew (Unsigned `GET /v1/time`)

`GET https://api.paymos.io/v1/time` is anonymous and requires no authentication headers:

```java
import org.vaadin.addons.paymos.PaymosServerTimeClient;

PaymosServerTimeClient timeClient = new PaymosServerTimeClient();
PaymosServerTimeClient.ServerTimeResult result = timeClient.fetchServerTime();
long skewSeconds = result.skewSeconds();
```

## Building the Vaadin Directory Package

```bash
mvn --batch-mode clean install -Pdirectory
```

This runs `-Xlint:all -Werror`, strict `<doclint>all</doclint>` Javadoc generation, the full JUnit 5 test suite (including all 20/20 Paymos SDK conformance vectors), and creates `target/paymos-flow-1.0.0.zip` ready for Vaadin Directory upload.

## Documentation & Legal

- [Paymos Overview & API Docs](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)

## Support & Security

- Support: `support@paymos.io`
- Security disclosures: `security@paymos.io` (see [SECURITY.md](https://github.com/Paymos-labs/vaadin-paymos/blob/main/SECURITY.md))
- Source repository: [https://github.com/Paymos-labs/vaadin-paymos](https://github.com/Paymos-labs/vaadin-paymos)
- License: MIT (`Copyright (c) 2026 Paymos Labs`)
