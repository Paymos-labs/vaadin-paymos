package org.vaadin.addons.paymos;

import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.dom.Style;
import java.util.Objects;

/**
 * Confirmation and hosted-checkout modal dialog for Vaadin Flow 24 applications.
 *
 * <p>Displays a strictly validated invoice amount and currency ({@link PaymosCatalog}), a live
 * status badge for all 9 canonical {@link PaymosCatalog.InvoiceStatus} values, an optional
 * {@link PaymosAcceptedAssetsBadge}, and an embedded {@link PaymosCheckoutButton}. Stores zero API
 * keys or signing secrets in Vaadin UI/session state and renders exclusively via DOM-safe
 * {@code setText} calls (zero raw HTML, zero {@code executeJs}).
 */
public final class PaymosCheckoutDialog extends Dialog {

    private static final long serialVersionUID = 1L;

    /** Default modal header title. */
    public static final String DEFAULT_TITLE = "Paymos Crypto Checkout";

    /** Text span displaying the validated invoice amount and currency. */
    private final Span amountValueSpan = new Span();
    /** Accessible status badge displaying the canonical invoice lifecycle status. */
    private final Span statusBadgeSpan = new Span();
    /** Optional plain-text span displaying the merchant order or invoice reference. */
    private final Span referenceSpan = new Span();
    /** Embedded badge showing Paymos's accepted assets and mainnet networks. */
    private final PaymosAcceptedAssetsBadge acceptedAssetsBadge;
    /** Embedded strictly validated hosted checkout button. */
    private final PaymosCheckoutButton checkoutButton;
    /** Footer button that closes the confirmation dialog. */
    private final Button closeButton;

    /** Current canonical Paymos invoice lifecycle status. */
    private PaymosCatalog.InvoiceStatus status;
    /** Formatted invoice amount and currency string. */
    private String formattedAmount;
    /** Optional merchant invoice reference label. */
    private String invoiceReference;
    /** Active visual theme applied across the dialog and child components. */
    private PaymosTheme theme;

    /**
     * Creates a Paymos checkout confirmation dialog with the default header title.
     *
     * @param paymentUrl canonical {@code https://checkout.paymos.io/invoice/{id}} or {@code https://pay.paymos.io/i/{id}} URL
     * @param amount positive canonical decimal amount
     * @param currency supported Paymos invoice currency (45 fiats, 4 stablecoins, or {@code XAUT})
     * @param status canonical Paymos {@link PaymosCatalog.InvoiceStatus}
     * @throws IllegalArgumentException if {@code paymentUrl}, {@code amount}, or {@code currency} is invalid
     */
    public PaymosCheckoutDialog(
            String paymentUrl,
            String amount,
            String currency,
            PaymosCatalog.InvoiceStatus status
    ) {
        this(paymentUrl, amount, currency, status, DEFAULT_TITLE);
    }

    /**
     * Creates a Paymos checkout confirmation dialog with a custom header title.
     *
     * @param paymentUrl canonical Paymos Hosted Checkout URL
     * @param amount positive canonical decimal amount
     * @param currency supported Paymos invoice currency
     * @param status canonical Paymos {@link PaymosCatalog.InvoiceStatus}
     * @param title safe modal header title text
     * @throws IllegalArgumentException if any argument fails strict validation
     */
    public PaymosCheckoutDialog(
            String paymentUrl,
            String amount,
            String currency,
            PaymosCatalog.InvoiceStatus status,
            String title
    ) {
        Objects.requireNonNull(status, "status");
        String validatedTitle = PaymosCheckoutButton.validateSafeUiText(title, "Dialog title");
        String validatedFormattedAmount = PaymosCatalog.formatInvoiceAmount(amount, currency);

        this.checkoutButton = new PaymosCheckoutButton(paymentUrl, PaymosCheckoutButton.DEFAULT_LABEL, amount, currency);
        this.acceptedAssetsBadge = new PaymosAcceptedAssetsBadge(PaymosTheme.LIGHT);
        this.closeButton = new Button("Close", event -> close());
        this.status = status;
        this.formattedAmount = validatedFormattedAmount;
        this.invoiceReference = null;
        this.theme = PaymosTheme.LIGHT;

        setModal(true);
        setCloseOnEsc(true);
        setCloseOnOutsideClick(false);
        super.setHeaderTitle(validatedTitle);
        getElement().setAttribute("data-paymos-component", "checkout-dialog");

        initializeBodyAndFooter();
    }

    /**
     * Validates and sets the modal header title using DOM-safe text only, rejecting control
     * characters, unpaired UTF-16 surrogates, and embedded Paymos credentials or secrets.
     *
     * @param title safe modal header title text
     * @throws IllegalArgumentException if {@code title} is blank, oversized, or contains controls/secrets
     */
    @Override
    public void setHeaderTitle(String title) {
        super.setHeaderTitle(PaymosCheckoutButton.validateSafeUiText(title, "Dialog title"));
    }

    private void initializeBodyAndFooter() {
        VerticalLayout content = new VerticalLayout();
        content.setPadding(false);
        content.setSpacing(true);
        content.setWidthFull();

        HorizontalLayout summaryRow = new HorizontalLayout();
        summaryRow.setWidthFull();
        summaryRow.setJustifyContentMode(FlexComponent.JustifyContentMode.BETWEEN);
        summaryRow.setAlignItems(FlexComponent.Alignment.CENTER);

        amountValueSpan.getElement().setAttribute("data-paymos-field", "amount");
        amountValueSpan.getStyle().set("font-size", "1.25rem");
        amountValueSpan.getStyle().set("font-weight", "700");
        amountValueSpan.getStyle().set("font-variant-numeric", "tabular-nums");

        statusBadgeSpan.getElement().setAttribute("role", "status");
        statusBadgeSpan.getElement().setAttribute("data-paymos-field", "status");
        statusBadgeSpan.getStyle().set("padding", "4px 10px");
        statusBadgeSpan.getStyle().set("border-radius", "9999px");
        statusBadgeSpan.getStyle().set("font-size", "0.75rem");
        statusBadgeSpan.getStyle().set("font-weight", "600");

        summaryRow.add(amountValueSpan, statusBadgeSpan);

        referenceSpan.getElement().setAttribute("data-paymos-field", "reference");
        referenceSpan.getStyle().set("font-size", "0.8125rem");
        referenceSpan.getStyle().set("opacity", "0.8");
        referenceSpan.setVisible(false);

        content.add(summaryRow, referenceSpan, acceptedAssetsBadge);
        add(content);

        closeButton.getElement().setAttribute("data-paymos-action", "close");
        getFooter().add(closeButton, checkoutButton);

        applyAmount();
        applyStatus();
        applyTheme();
    }

    /**
     * Updates the invoice status badge for any of the 9 canonical {@link PaymosCatalog.InvoiceStatus} values.
     *
     * @param status non-null canonical invoice status
     * @return this dialog for fluent chaining
     */
    public PaymosCheckoutDialog setStatus(PaymosCatalog.InvoiceStatus status) {
        this.status = Objects.requireNonNull(status, "status");
        applyStatus();
        return this;
    }

    /**
     * Returns the current canonical invoice status.
     *
     * @return active {@link PaymosCatalog.InvoiceStatus}
     */
    public PaymosCatalog.InvoiceStatus getStatus() {
        return status;
    }

    /**
     * Updates the validated invoice amount and currency on both the dialog summary and embedded checkout button.
     *
     * @param amount positive canonical decimal amount
     * @param currency supported Paymos invoice currency
     * @return this dialog for fluent chaining
     * @throws IllegalArgumentException if amount or currency is invalid
     */
    public PaymosCheckoutDialog setAmount(String amount, String currency) {
        String nextFormatted = PaymosCatalog.formatInvoiceAmount(amount, currency);
        this.checkoutButton.setAmount(amount, currency);
        this.formattedAmount = nextFormatted;
        applyAmount();
        return this;
    }

    /**
     * Returns the formatted amount and currency displayed by this dialog.
     *
     * @return formatted amount string (for example {@code "47.00 USD"})
     */
    public String getFormattedAmount() {
        return formattedAmount;
    }

    /**
     * Updates the hosted checkout URL on the embedded {@link PaymosCheckoutButton} after strict validation.
     *
     * @param paymentUrl canonical Paymos Hosted Checkout URL
     * @return this dialog for fluent chaining
     * @throws IllegalArgumentException if {@code paymentUrl} fails allowlist validation
     */
    public PaymosCheckoutDialog setPaymentUrl(String paymentUrl) {
        this.checkoutButton.setPaymentUrl(paymentUrl);
        return this;
    }

    /**
     * Returns the strictly validated hosted checkout URL.
     *
     * @return canonical checkout URL string
     */
    public String getPaymentUrl() {
        return checkoutButton.getPaymentUrl();
    }

    /**
     * Sets an optional merchant order or invoice reference displayed as plain text (rejecting control
     * characters, unpaired surrogates, and Paymos credentials/secrets).
     *
     * @param reference safe reference label (for example {@code "Order #1042"})
     * @return this dialog for fluent chaining
     * @throws IllegalArgumentException if blank, oversized, or containing controls/secrets
     */
    public PaymosCheckoutDialog setInvoiceReference(String reference) {
        this.invoiceReference = PaymosCheckoutButton.validateSafeUiText(reference, "Invoice reference");
        referenceSpan.setText(this.invoiceReference);
        referenceSpan.setVisible(true);
        return this;
    }

    /**
     * Clears the optional invoice reference text.
     *
     * @return this dialog for fluent chaining
     */
    public PaymosCheckoutDialog clearInvoiceReference() {
        this.invoiceReference = null;
        referenceSpan.setText("");
        referenceSpan.setVisible(false);
        return this;
    }

    /**
     * Returns the current optional invoice reference, or {@code null} if unset.
     *
     * @return invoice reference text or {@code null}
     */
    public String getInvoiceReference() {
        return invoiceReference;
    }

    /**
     * Applies a theme ({@link PaymosTheme#LIGHT} or {@link PaymosTheme#DARK}) to the dialog,
     * embedded {@link PaymosCheckoutButton}, and {@link PaymosAcceptedAssetsBadge}.
     *
     * @param theme non-null visual theme
     * @return this dialog for fluent chaining
     */
    public PaymosCheckoutDialog setTheme(PaymosTheme theme) {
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

    /**
     * Controls whether the embedded {@link PaymosAcceptedAssetsBadge} is shown inside the modal body.
     *
     * @param showAcceptedAssets {@code true} to show accepted assets and networks
     * @return this dialog for fluent chaining
     */
    public PaymosCheckoutDialog setShowAcceptedAssets(boolean showAcceptedAssets) {
        acceptedAssetsBadge.setVisible(showAcceptedAssets);
        return this;
    }

    /**
     * Sets the visible label text of the embedded checkout button.
     *
     * @param label safe button label text
     * @return this dialog for fluent chaining
     * @throws IllegalArgumentException if {@code label} is invalid or contains secrets
     */
    public PaymosCheckoutDialog setCheckoutButtonLabel(String label) {
        checkoutButton.setLabel(label);
        return this;
    }

    /**
     * Returns the visible label text of the embedded checkout button.
     *
     * @return button label text
     */
    public String getCheckoutButtonLabel() {
        return checkoutButton.getLabel();
    }

    /**
     * Controls whether the embedded checkout button opens checkout in a new browser tab.
     *
     * @param openInNewTab {@code true} to set {@code target="_blank"}
     * @return this dialog for fluent chaining
     */
    public PaymosCheckoutDialog setCheckoutOpenInNewTab(boolean openInNewTab) {
        checkoutButton.setOpenInNewTab(openInNewTab);
        return this;
    }

    /**
     * Returns {@code true} when the embedded checkout button opens in a new tab.
     *
     * @return {@code true} if {@code target="_blank"} is enabled
     */
    public boolean isCheckoutOpenInNewTab() {
        return checkoutButton.isOpenInNewTab();
    }

    /**
     * Sets a custom accessible ARIA label on the embedded checkout button.
     *
     * @param ariaLabel custom ARIA label text
     * @return this dialog for fluent chaining
     * @throws IllegalArgumentException if invalid or containing secrets
     */
    public PaymosCheckoutDialog setCheckoutAriaLabel(String ariaLabel) {
        checkoutButton.setAriaLabel(ariaLabel);
        return this;
    }

    /**
     * Resets the embedded checkout button ARIA label to its computed default.
     *
     * @return this dialog for fluent chaining
     */
    public PaymosCheckoutDialog clearCheckoutAriaLabel() {
        checkoutButton.clearAriaLabel();
        return this;
    }

    /**
     * Returns the effective ARIA label of the embedded checkout button.
     *
     * @return effective ARIA label
     */
    public String getCheckoutAriaLabel() {
        return checkoutButton.getAriaLabel();
    }

    /**
     * Selects the mainnet network scope displayed by the embedded accepted assets badge.
     *
     * @param networkScope non-null network scope
     * @return this dialog for fluent chaining
     */
    public PaymosCheckoutDialog setAcceptedAssetsNetworkScope(PaymosAcceptedAssetsBadge.NetworkScope networkScope) {
        acceptedAssetsBadge.setNetworkScope(networkScope);
        return this;
    }

    /**
     * Controls whether the mainnet networks row is shown on the embedded accepted assets badge.
     *
     * @param showNetworks {@code true} to display mainnet networks
     * @return this dialog for fluent chaining
     */
    public PaymosCheckoutDialog setShowAcceptedAssetsNetworks(boolean showNetworks) {
        acceptedAssetsBadge.setShowNetworks(showNetworks);
        return this;
    }

    /**
     * Package-private accessor for tests; external callers mutate dialog state through synchronized
     * dialog methods so amount, URL, and theme stay consistent between the summary and button.
     */
    PaymosCheckoutButton getCheckoutButton() {
        return checkoutButton;
    }

    /** Package-private accessor for tests. */
    PaymosAcceptedAssetsBadge getAcceptedAssetsBadge() {
        return acceptedAssetsBadge;
    }

    private void applyAmount() {
        amountValueSpan.setText(formattedAmount);
    }

    private void applyStatus() {
        statusBadgeSpan.setText(status.displayLabel());
        statusBadgeSpan.getElement().setAttribute("data-paymos-status", status.wireValue());
        statusBadgeSpan.getElement().setAttribute("data-paymos-terminal", Boolean.toString(status.isTerminal()));
        statusBadgeSpan.getElement().setAttribute("data-paymos-paid", Boolean.toString(status.isPaid()));
        applyStatusBadgeColors();
    }

    private void applyTheme() {
        getElement().setAttribute("data-paymos-theme", theme.attributeValue());
        checkoutButton.setTheme(theme);
        acceptedAssetsBadge.setTheme(theme);
        applyStatusBadgeColors();
    }

    private void applyStatusBadgeColors() {
        Style style = statusBadgeSpan.getStyle();
        if (status.isPaid()) {
            style.set("background-color", "#DCFCE7");
            style.set("color", "#166534");
        } else if (status == PaymosCatalog.InvoiceStatus.EXPIRED
                || status == PaymosCatalog.InvoiceStatus.CANCELLED
                || status == PaymosCatalog.InvoiceStatus.UNDERPAID) {
            style.set("background-color", "#FEE2E2");
            style.set("color", "#991B1B");
        } else {
            style.set("background-color", theme == PaymosTheme.DARK ? "#1E293B" : "#E0F2FE");
            style.set("color", theme == PaymosTheme.DARK ? "#E0F2FE" : "#075985");
        }
    }
}
