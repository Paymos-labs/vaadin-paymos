package org.vaadin.addons.paymos;

import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.html.Anchor;
import com.vaadin.flow.component.html.AnchorTarget;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.dom.Style;
import java.net.URI;
import java.util.Objects;

/**
 * Vaadin Flow 24 checkout button component linking strictly to an allowlisted Paymos Hosted
 * Checkout URL ({@code https://checkout.paymos.io/invoice/{id}} or
 * {@code https://pay.paymos.io/i/{id}}).
 *
 * <p>Security properties:
 * <ul>
 *   <li>Validates {@code paymentUrl} via {@link PaymosCheckoutUrl#validate(String)} before writing
 *       {@code href}; never renders an unvalidated URL</li>
 *   <li>Always sets {@code rel="noopener noreferrer"} and sets {@code target="_blank"} when
 *       {@code openInNewTab} is enabled</li>
 *   <li>Validates optional amount and currency against {@link PaymosCatalog} (45 ISO 4217 fiats,
 *       4 stablecoins, and gold-backed {@code XAUT} with exact minor-unit precision)</li>
 *   <li>Uses DOM-safe {@code setText} only (zero {@code innerHTML}, zero {@code executeJs}) and
 *       rejects control characters, unpaired surrogates, and embedded Paymos credential prefixes</li>
 * </ul>
 */
public final class PaymosCheckoutButton extends Composite<Anchor> {

    private static final long serialVersionUID = 1L;

    /** Default button label text. */
    public static final String DEFAULT_LABEL = "Pay with crypto";

    /** Maximum permitted label or ARIA label character length. */
    public static final int MAX_TEXT_LENGTH = 160;

    /** Inner text span rendering the button label. */
    private final Span labelSpan = new Span();
    /** Inner text span rendering the optional formatted amount and currency. */
    private final Span amountSpan = new Span();

    /** Strictly allowlisted Paymos Hosted Checkout URI. */
    private URI validatedPaymentUri;
    /** Validated visible button label text. */
    private String label;
    /** Optional validated and formatted invoice amount and currency. */
    private String formattedAmount;
    /** Optional custom accessible ARIA label override. */
    private String customAriaLabel;
    /** Whether {@code target="_blank"} is enabled for checkout navigation. */
    private boolean openInNewTab;
    /** Active visual theme applied via {@code data-paymos-theme}. */
    private PaymosTheme theme;

    /**
     * Creates a checkout button targeting a validated Paymos Hosted Checkout URL with default label
     * ({@value #DEFAULT_LABEL}), light theme, and {@code target="_blank"}.
     *
     * @param paymentUrl canonical {@code https://checkout.paymos.io/invoice/{id}} or {@code https://pay.paymos.io/i/{id}} URL
     * @throws IllegalArgumentException if {@code paymentUrl} fails allowlist validation
     */
    public PaymosCheckoutButton(String paymentUrl) {
        this(paymentUrl, DEFAULT_LABEL);
    }

    /**
     * Creates a checkout button with a custom text label.
     *
     * @param paymentUrl canonical Paymos Hosted Checkout URL
     * @param label visible button label text
     * @throws IllegalArgumentException if {@code paymentUrl} or {@code label} is invalid
     */
    public PaymosCheckoutButton(String paymentUrl, String label) {
        this.validatedPaymentUri = PaymosCheckoutUrl.validate(paymentUrl);
        this.label = validateSafeUiText(label, "Button label");
        this.formattedAmount = null;
        this.customAriaLabel = null;
        this.openInNewTab = true;
        this.theme = PaymosTheme.LIGHT;

        initializeRoot();
    }

    /**
     * Creates a checkout button displaying a validated invoice amount and currency alongside the label.
     *
     * @param paymentUrl canonical Paymos Hosted Checkout URL
     * @param label visible button label text
     * @param amount positive canonical decimal amount (for example {@code "47.00"} or {@code "1000"})
     * @param currency supported Paymos invoice currency (45 fiats, 4 stablecoins, or {@code XAUT})
     * @throws IllegalArgumentException if any argument fails strict validation
     */
    public PaymosCheckoutButton(String paymentUrl, String label, String amount, String currency) {
        this.validatedPaymentUri = PaymosCheckoutUrl.validate(paymentUrl);
        this.label = validateSafeUiText(label, "Button label");
        this.formattedAmount = PaymosCatalog.formatInvoiceAmount(amount, currency);
        this.customAriaLabel = null;
        this.openInNewTab = true;
        this.theme = PaymosTheme.LIGHT;

        initializeRoot();
    }

    private void initializeRoot() {
        Anchor anchor = getContent();
        anchor.addClassName("paymos-checkout-button");
        anchor.getElement().setAttribute("data-paymos-component", "checkout-button");

        labelSpan.addClassName("paymos-checkout-button__label");
        amountSpan.addClassName("paymos-checkout-button__amount");
        anchor.add(labelSpan, amountSpan);

        applyBaseLayoutStyles(anchor.getStyle());
        applyPaymentUri();
        applyNavigationAttributes();
        applyTheme();
        applyTextAndAria();
    }

    /**
     * Updates the checkout destination URL after strictly validating it with
     * {@link PaymosCheckoutUrl#validate(String)}. Throws before mutating state if invalid.
     *
     * @param paymentUrl canonical Paymos Hosted Checkout URL
     * @return this component for fluent chaining
     * @throws IllegalArgumentException if {@code paymentUrl} fails allowlist validation
     */
    public PaymosCheckoutButton setPaymentUrl(String paymentUrl) {
        this.validatedPaymentUri = PaymosCheckoutUrl.validate(paymentUrl);
        applyPaymentUri();
        return this;
    }

    /**
     * Returns the strictly validated hosted checkout URL string.
     *
     * @return canonical ASCII checkout URL
     */
    public String getPaymentUrl() {
        return validatedPaymentUri.toASCIIString();
    }

    /**
     * Returns the strictly validated hosted checkout {@link URI}.
     *
     * @return validated checkout URI
     */
    public URI getPaymentUri() {
        return validatedPaymentUri;
    }

    /**
     * Sets the visible button label using DOM-safe {@code setText} only.
     *
     * @param label visible label text
     * @return this component for fluent chaining
     * @throws IllegalArgumentException if blank, oversized, or containing controls/secrets
     */
    public PaymosCheckoutButton setLabel(String label) {
        this.label = validateSafeUiText(label, "Button label");
        applyTextAndAria();
        return this;
    }

    /**
     * Returns the current visible button label text.
     *
     * @return label text
     */
    public String getLabel() {
        return label;
    }

    /**
     * Validates and sets the displayed invoice amount and currency according to {@link PaymosCatalog}.
     *
     * @param amount positive canonical decimal string
     * @param currency supported Paymos invoice currency
     * @return this component for fluent chaining
     * @throws IllegalArgumentException if amount or currency is invalid or exceeds minor-unit precision
     */
    public PaymosCheckoutButton setAmount(String amount, String currency) {
        this.formattedAmount = PaymosCatalog.formatInvoiceAmount(amount, currency);
        applyTextAndAria();
        return this;
    }

    /**
     * Clears the optional displayed invoice amount.
     *
     * @return this component for fluent chaining
     */
    public PaymosCheckoutButton clearAmount() {
        this.formattedAmount = null;
        applyTextAndAria();
        return this;
    }

    /**
     * Returns the formatted amount and currency string (for example {@code "47.00 USD"}), or {@code null} if unset.
     *
     * @return formatted amount string or {@code null}
     */
    public String getFormattedAmount() {
        return formattedAmount;
    }

    /**
     * Controls whether checkout opens in a new browser tab ({@code target="_blank"}).
     * {@code rel="noopener noreferrer"} is always applied regardless of this setting.
     *
     * @param openInNewTab {@code true} to set {@code target="_blank"}
     * @return this component for fluent chaining
     */
    public PaymosCheckoutButton setOpenInNewTab(boolean openInNewTab) {
        this.openInNewTab = openInNewTab;
        applyNavigationAttributes();
        applyTextAndAria();
        return this;
    }

    /**
     * Returns {@code true} when {@code target="_blank"} is enabled.
     *
     * @return {@code true} if opening in a new tab
     */
    public boolean isOpenInNewTab() {
        return openInNewTab;
    }

    /**
     * Sets a custom accessible {@code aria-label} attribute on the anchor element.
     *
     * @param ariaLabel custom ARIA label text
     * @return this component for fluent chaining
     * @throws IllegalArgumentException if blank, oversized, or containing controls/secrets
     */
    public PaymosCheckoutButton setAriaLabel(String ariaLabel) {
        this.customAriaLabel = validateSafeUiText(ariaLabel, "ARIA label");
        applyTextAndAria();
        return this;
    }

    /**
     * Resets {@code aria-label} to the computed default derived from label, amount, and target behavior.
     *
     * @return this component for fluent chaining
     */
    public PaymosCheckoutButton clearAriaLabel() {
        this.customAriaLabel = null;
        applyTextAndAria();
        return this;
    }

    /**
     * Returns the active {@code aria-label} attribute value rendered on the root anchor element.
     *
     * @return effective ARIA label
     */
    public String getAriaLabel() {
        return getContent().getElement().getAttribute("aria-label");
    }

    /**
     * Sets the visual theme ({@link PaymosTheme#LIGHT} or {@link PaymosTheme#DARK}) and updates
     * {@code data-paymos-theme}.
     *
     * @param theme non-null theme
     * @return this component for fluent chaining
     */
    public PaymosCheckoutButton setTheme(PaymosTheme theme) {
        this.theme = Objects.requireNonNull(theme, "theme");
        applyTheme();
        return this;
    }

    /**
     * Returns the active visual theme.
     *
     * @return active {@link PaymosTheme}
     */
    public PaymosTheme getTheme() {
        return theme;
    }

    private void applyPaymentUri() {
        getContent().setHref(validatedPaymentUri.toASCIIString());
    }

    private void applyNavigationAttributes() {
        Anchor anchor = getContent();
        anchor.getElement().setAttribute("rel", "noopener noreferrer");
        if (openInNewTab) {
            anchor.setTarget(AnchorTarget.BLANK);
        } else {
            anchor.getElement().removeAttribute("target");
        }
    }

    private void applyTheme() {
        Anchor anchor = getContent();
        anchor.getElement().setAttribute("data-paymos-theme", theme.attributeValue());
        Style style = anchor.getStyle();
        Style amountStyle = amountSpan.getStyle();
        if (theme == PaymosTheme.DARK) {
            style.set("background-color", "#0F172A");
            style.set("color", "#F8FAFC");
            style.set("border", "1px solid #334155");
            amountStyle.set("background-color", "rgba(248, 250, 252, 0.14)");
            amountStyle.set("color", "#F8FAFC");
        } else {
            style.set("background-color", "#111827");
            style.set("color", "#FFFFFF");
            style.set("border", "1px solid #111827");
            amountStyle.set("background-color", "rgba(255, 255, 255, 0.16)");
            amountStyle.set("color", "#FFFFFF");
        }
    }

    private void applyTextAndAria() {
        labelSpan.setText(label);
        if (formattedAmount != null) {
            amountSpan.setText(formattedAmount);
            amountSpan.setVisible(true);
            amountSpan.getStyle().set("padding", "2px 8px");
            amountSpan.getStyle().set("border-radius", "9999px");
            amountSpan.getStyle().set("font-size", "0.875em");
            amountSpan.getStyle().set("font-variant-numeric", "tabular-nums");
        } else {
            amountSpan.setText("");
            amountSpan.setVisible(false);
        }

        String effectiveAria = customAriaLabel != null
                ? customAriaLabel
                : buildDefaultAriaLabel();
        getContent().getElement().setAttribute("aria-label", effectiveAria);
    }

    private String buildDefaultAriaLabel() {
        StringBuilder sb = new StringBuilder(label);
        if (formattedAmount != null) {
            sb.append(" (").append(formattedAmount).append(')');
        }
        if (openInNewTab) {
            sb.append(" - opens Paymos Checkout in a new tab");
        }
        return sb.toString();
    }

    private static void applyBaseLayoutStyles(Style style) {
        style.set("display", "inline-flex");
        style.set("align-items", "center");
        style.set("justify-content", "center");
        style.set("gap", "8px");
        style.set("padding", "10px 18px");
        style.set("border-radius", "10px");
        style.set("font-weight", "600");
        style.set("font-size", "0.9375rem");
        style.set("line-height", "1.25");
        style.set("text-decoration", "none");
        style.set("cursor", "pointer");
    }

    static String validateSafeUiText(String text, String fieldName) {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException(fieldName + " is required.");
        }
        if (PaymosRedactor.containsControlChar(text) || PaymosRedactor.containsUnpairedSurrogate(text)) {
            throw new IllegalArgumentException(
                    fieldName + " must not contain control characters or unpaired UTF-16 surrogates.");
        }
        String trimmed = text.trim();
        if (trimmed.length() > MAX_TEXT_LENGTH) {
            throw new IllegalArgumentException(
                    fieldName + " must not exceed " + MAX_TEXT_LENGTH + " characters.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed)
                || !PaymosRedactor.redactSecrets(trimmed).equals(trimmed)) {
            throw new IllegalArgumentException(
                    fieldName + " must not contain Paymos credentials or secrets.");
        }
        return trimmed;
    }
}
