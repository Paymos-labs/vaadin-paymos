package org.vaadin.addons.paymos;

import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.dom.Style;
import java.util.List;
import java.util.Objects;

/**
 * Accessible, zero-external-request Vaadin Flow 24 badge component displaying Paymos's supported
 * settlement assets and mainnet networks.
 *
 * <p>Maintains strict semantic separation between:
 * <ul>
 *   <li>4 stablecoins ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI})</li>
 *   <li>1 gold-backed asset ({@code XAUT}, rendered in its own separate group)</li>
 *   <li>Supported mainnet networks (13 invoice deposit networks with {@code NEAR} and {@code SUI}
 *       marked deposit-only, or 11 Payment Channel and withdrawal networks)</li>
 * </ul>
 * Renders strictly via DOM-safe {@code setText} calls with zero remote assets, zero raw HTML, and
 * zero {@code executeJs}.
 */
public final class PaymosAcceptedAssetsBadge extends Composite<Div> {

    private static final long serialVersionUID = 1L;

    /** Selects which canonical Paymos network set the badge displays. */
    public enum NetworkScope {
        /** All 13 mainnet invoice deposit networks ({@code NEAR} and {@code SUI} are deposit-only). */
        INVOICE_DEPOSITS,
        /** The 11 mainnet Payment Channel and withdrawal networks ({@code NEAR} and {@code SUI} excluded). */
        PAYMENT_CHANNELS_AND_WITHDRAWALS
    }

    /** Container rendering the 4 stablecoin chips. */
    private final Div stablecoinsGroup = new Div();
    /** Container rendering the gold-backed {@code XAUT} chip separately from stablecoins. */
    private final Div goldBackedGroup = new Div();
    /** Container rendering the supported mainnet network chips. */
    private final Div networksGroup = new Div();

    /** Active visual theme applied to the badge. */
    private PaymosTheme theme;
    /** Active network scope (13 invoice deposit networks or 11 Payment Channel/withdrawal networks). */
    private NetworkScope networkScope;
    /** Whether the mainnet networks row is displayed. */
    private boolean showNetworks;

    /**
     * Creates a light-themed badge listing all 4 stablecoins, gold-backed {@code XAUT}, and all
     * 13 invoice deposit mainnet networks.
     */
    public PaymosAcceptedAssetsBadge() {
        this(PaymosTheme.LIGHT);
    }

    /**
     * Creates a badge with the specified theme.
     *
     * @param theme visual theme ({@link PaymosTheme#LIGHT} or {@link PaymosTheme#DARK})
     */
    public PaymosAcceptedAssetsBadge(PaymosTheme theme) {
        this.theme = Objects.requireNonNull(theme, "theme");
        this.networkScope = NetworkScope.INVOICE_DEPOSITS;
        this.showNetworks = true;

        initializeRoot();
    }

    private void initializeRoot() {
        Div root = getContent();
        root.addClassName("paymos-accepted-assets-badge");
        root.getElement().setAttribute("role", "region");
        root.getElement().setAttribute("aria-label", "Accepted Paymos crypto assets and networks");
        root.getElement().setAttribute("data-paymos-component", "accepted-assets-badge");

        stablecoinsGroup.getElement().setAttribute("data-paymos-group", "stablecoins");
        goldBackedGroup.getElement().setAttribute("data-paymos-group", "gold-backed");
        networksGroup.getElement().setAttribute("data-paymos-group", "networks");

        root.add(stablecoinsGroup, goldBackedGroup, networksGroup);
        renderContent();
    }

    /**
     * Sets the visual theme ({@link PaymosTheme#LIGHT} or {@link PaymosTheme#DARK}).
     *
     * @param theme non-null theme
     * @return this component for fluent chaining
     */
    public PaymosAcceptedAssetsBadge setTheme(PaymosTheme theme) {
        this.theme = Objects.requireNonNull(theme, "theme");
        renderContent();
        return this;
    }

    /**
     * Returns the current visual theme.
     *
     * @return active {@link PaymosTheme}
     */
    public PaymosTheme getTheme() {
        return theme;
    }

    /**
     * Selects whether to show all 13 invoice deposit networks or the 11 Payment Channel and
     * withdrawal networks.
     *
     * @param networkScope non-null network scope
     * @return this component for fluent chaining
     */
    public PaymosAcceptedAssetsBadge setNetworkScope(NetworkScope networkScope) {
        this.networkScope = Objects.requireNonNull(networkScope, "networkScope");
        renderContent();
        return this;
    }

    /**
     * Returns the active network display scope.
     *
     * @return current {@link NetworkScope}
     */
    public NetworkScope getNetworkScope() {
        return networkScope;
    }

    /**
     * Controls whether the mainnet networks row is visible.
     *
     * @param showNetworks {@code true} to display supported networks
     * @return this component for fluent chaining
     */
    public PaymosAcceptedAssetsBadge setShowNetworks(boolean showNetworks) {
        this.showNetworks = showNetworks;
        networksGroup.setVisible(showNetworks);
        return this;
    }

    /**
     * Returns {@code true} if the mainnet networks section is visible.
     *
     * @return {@code true} when networks are displayed
     */
    public boolean isShowNetworks() {
        return showNetworks;
    }

    /**
     * Returns the immutable list of canonical network wire codes displayed for the current scope.
     *
     * @return 13 invoice deposit networks or 11 Payment Channel/withdrawal networks
     */
    public List<String> getDisplayedNetworks() {
        return networkScope == NetworkScope.INVOICE_DEPOSITS
                ? PaymosCatalog.INVOICE_DEPOSIT_NETWORKS
                : PaymosCatalog.PAYMENT_CHANNEL_NETWORKS;
    }

    private void renderContent() {
        boolean dark = theme == PaymosTheme.DARK;
        Div root = getContent();
        root.getElement().setAttribute("data-paymos-theme", theme.attributeValue());

        Style rootStyle = root.getStyle();
        rootStyle.set("display", "flex");
        rootStyle.set("flex-direction", "column");
        rootStyle.set("gap", "8px");
        rootStyle.set("padding", "12px 14px");
        rootStyle.set("border-radius", "12px");
        rootStyle.set("font-size", "0.8125rem");
        rootStyle.set("background-color", dark ? "#0F172A" : "#F8FAFC");
        rootStyle.set("color", dark ? "#E2E8F0" : "#0F172A");
        rootStyle.set("border", dark ? "1px solid #334155" : "1px solid #E2E8F0");

        rebuildChipGroup(
                stablecoinsGroup,
                "Stablecoins",
                PaymosCatalog.STABLECOINS,
                "data-paymos-asset",
                false,
                dark
        );
        rebuildChipGroup(
                goldBackedGroup,
                "Gold-backed asset",
                PaymosCatalog.GOLD_BACKED_ASSETS,
                "data-paymos-asset",
                false,
                dark
        );
        String networkHeading = networkScope == NetworkScope.INVOICE_DEPOSITS
                ? "Mainnet deposit networks (13)"
                : "Payment Channel & withdrawal networks (11)";
        rebuildChipGroup(
                networksGroup,
                networkHeading,
                getDisplayedNetworks(),
                "data-paymos-network",
                true,
                dark
        );
        networksGroup.setVisible(showNetworks);
    }

    private static void rebuildChipGroup(
            Div group,
            String headingText,
            List<String> items,
            String itemAttribute,
            boolean markDepositOnly,
            boolean dark
    ) {
        group.removeAll();
        Style groupStyle = group.getStyle();
        groupStyle.set("display", "flex");
        groupStyle.set("flex-wrap", "wrap");
        groupStyle.set("align-items", "center");
        groupStyle.set("gap", "6px");

        Span heading = new Span();
        heading.setText(headingText + ":");
        heading.getStyle().set("font-weight", "600");
        heading.getStyle().set("color", dark ? "#94A3B8" : "#475569");
        heading.getStyle().set("margin-right", "2px");
        group.add(heading);

        for (String item : items) {
            Span chip = new Span();
            chip.getElement().setAttribute(itemAttribute, item);
            boolean depositOnly = markDepositOnly && PaymosCatalog.isDepositOnlyNetwork(item);
            if (depositOnly) {
                chip.getElement().setAttribute("data-paymos-deposit-only", "true");
                chip.setText(item + " (deposit-only)");
            } else {
                chip.setText(item);
            }
            Style chipStyle = chip.getStyle();
            chipStyle.set("padding", "2px 8px");
            chipStyle.set("border-radius", "9999px");
            chipStyle.set("font-weight", "500");
            chipStyle.set("font-size", "0.75rem");
            chipStyle.set("background-color", dark ? "#1E293B" : "#FFFFFF");
            chipStyle.set("color", dark ? "#F8FAFC" : "#0F172A");
            chipStyle.set("border", dark ? "1px solid #334155" : "1px solid #CBD5E1");
            group.add(chip);
        }
    }
}
