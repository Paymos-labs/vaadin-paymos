/**
 * Server-only Java 17 Vaadin Flow 24 add-on for Paymos custodial crypto payments.
 *
 * <p>Provides strict Vaadin Flow UI components ({@link org.vaadin.addons.paymos.PaymosCheckoutButton},
 * {@link org.vaadin.addons.paymos.PaymosAcceptedAssetsBadge},
 * {@link org.vaadin.addons.paymos.PaymosCheckoutDialog}) backed by zero-dependency cryptographic
 * and protocol primitives aligned with the Paymos Merchant API v1 contract:
 * <ul>
 *   <li>Single shared API origin ({@code https://api.paymos.io}) for both Production and Sandbox</li>
 *   <li>Canonical hosted checkout URL allowlisting ({@code https://checkout.paymos.io/invoice/{id}}
 *       and {@code https://pay.paymos.io/i/{id}})</li>
 *   <li>Canonical HMAC-SHA256 request signing ({@code Authorization: HMAC-SHA256 {api_key}:{base64}}
 *       and {@code X-Request-Timestamp})</li>
 *   <li>Constant-time {@code X-Webhook-Signature} verification with primary/previous {@code whsec_*}
 *       rotation and bounded replay protection</li>
 *   <li>Strict RFC 9457 Problem Details handling and linear-time fail-closed secret redaction</li>
 *   <li>Unsigned {@code GET /v1/time} synchronization over JDK 17 {@code HttpClient}</li>
 * </ul>
 */
package org.vaadin.addons.paymos;
