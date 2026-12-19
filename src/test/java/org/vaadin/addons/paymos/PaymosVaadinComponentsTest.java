package org.vaadin.addons.paymos;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vaadin.flow.dom.Element;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * DOM, attribute, XSS, URL allowlist, and theme tests for Vaadin Flow 24 components:
 * {@link PaymosCheckoutButton}, {@link PaymosAcceptedAssetsBadge}, and {@link PaymosCheckoutDialog}.
 */
final class PaymosVaadinComponentsTest {

    private static final String VALID_FULL_URL = "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX";
    private static final String VALID_SHORT_URL = "https://pay.paymos.io/i/inv_prod_1";

    @Test
    void checkoutButtonValidatesUrlsSetsSecurityAttributesAndFormatsAmounts() {
        PaymosCheckoutButton btn = new PaymosCheckoutButton(VALID_FULL_URL, "Pay Invoice", "47.00", "USD");
        Element el = btn.getElement();

        assertEquals(VALID_FULL_URL, btn.getPaymentUrl());
        assertEquals(VALID_FULL_URL, el.getAttribute("href"));
        assertEquals("_blank", el.getAttribute("target"));
        assertEquals("noopener noreferrer", el.getAttribute("rel"));
        assertEquals("light", el.getAttribute("data-paymos-theme"));
        assertEquals("47.00 USD", btn.getFormattedAmount());
        assertTrue(btn.getAriaLabel().contains("Pay Invoice"));
        assertTrue(btn.getAriaLabel().contains("47.00 USD"));

        // Switching to same tab removes target but KEEPS rel="noopener noreferrer"
        btn.setOpenInNewTab(false);
        assertNull(el.getAttribute("target"));
        assertEquals("noopener noreferrer", el.getAttribute("rel"));

        // Dark theme + custom ARIA label + short URL + 0dp/3dp/6dp currencies
        btn.setTheme(PaymosTheme.DARK)
                .setAriaLabel("Complete crypto payment")
                .setPaymentUrl(VALID_SHORT_URL)
                .setAmount("1000", "JPY");
        assertEquals("dark", el.getAttribute("data-paymos-theme"));
        assertEquals("Complete crypto payment", el.getAttribute("aria-label"));
        assertEquals(VALID_SHORT_URL, el.getAttribute("href"));
        assertEquals("1000 JPY", btn.getFormattedAmount());

        btn.setAmount("0.125", "XAUT");
        assertEquals("0.125000 XAUT", btn.getFormattedAmount());

        // Strong exception safety: invalid setPaymentUrl throws and leaves previous valid href intact
        assertThrows(IllegalArgumentException.class, () -> btn.setPaymentUrl("javascript:alert(1)"));
        assertEquals(VALID_SHORT_URL, el.getAttribute("href"));
    }

    @Test
    void checkoutButtonBlocksUnsafeUrlsXssHtmlAndEmbeddedSecrets() {
        assertThrows(IllegalArgumentException.class, () -> new PaymosCheckoutButton("javascript:alert(1)"));
        assertThrows(IllegalArgumentException.class, () -> new PaymosCheckoutButton("data:text/html,hi"));
        assertThrows(IllegalArgumentException.class, () -> new PaymosCheckoutButton("https://checkout.paymos.io:443/invoice/inv_1"));
        assertThrows(IllegalArgumentException.class, () -> new PaymosCheckoutButton("https://checkout.paymos.io/invoice/inv_1?x=1"));
        assertThrows(IllegalArgumentException.class, () -> new PaymosCheckoutButton("https://evil.example/invoice/inv_1"));

        // Secrets in label or ARIA label fail closed so secrets never reach Vaadin UI/session state
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosCheckoutButton(VALID_FULL_URL, "Key sk_test_abc123"));
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosCheckoutButton(VALID_FULL_URL).setAriaLabel("Hook whsec_abc123"));

        // HTML-like label uses DOM-safe setText only (never innerHTML)
        String xssAttempt = "<img src=x onerror=alert(1)>";
        PaymosCheckoutButton xssBtn = new PaymosCheckoutButton(VALID_FULL_URL, xssAttempt);
        assertNull(xssBtn.getElement().getProperty("innerHTML"));
        List<Element> all = collectElements(xssBtn.getElement());
        boolean sawTextNodeWithPayload = false;
        for (Element node : all) {
            if (node.isTextNode()) {
                if (xssAttempt.equals(node.getText())) {
                    sawTextNodeWithPayload = true;
                }
                continue;
            }
            assertFalse("img".equalsIgnoreCase(node.getTag()));
            assertFalse("script".equalsIgnoreCase(node.getTag()));
            assertNull(node.getProperty("innerHTML"));
        }
        assertTrue(sawTextNodeWithPayload, "XSS-like label must be stored purely in a DOM text node");
        assertEquals(xssAttempt, xssBtn.getLabel());
    }

    @Test
    void acceptedAssetsBadgeSeparatesStablecoinsFromGoldBackedXautAndNetworks() {
        PaymosAcceptedAssetsBadge badge = new PaymosAcceptedAssetsBadge(PaymosTheme.DARK);
        Element root = badge.getElement();

        assertEquals("region", root.getAttribute("role"));
        assertEquals("dark", root.getAttribute("data-paymos-theme"));
        assertEquals(13, badge.getDisplayedNetworks().size());

        Element stablecoinsGroup = findByAttr(root, "data-paymos-group", "stablecoins");
        Element goldGroup = findByAttr(root, "data-paymos-group", "gold-backed");
        Element networksGroup = findByAttr(root, "data-paymos-group", "networks");

        List<String> stablecoinChips = collectAttrValues(stablecoinsGroup, "data-paymos-asset");
        List<String> goldChips = collectAttrValues(goldGroup, "data-paymos-asset");
        List<String> depositNetworks = collectAttrValues(networksGroup, "data-paymos-network");

        assertEquals(List.of("USDT", "USDC", "USD1", "DAI"), stablecoinChips);
        assertFalse(stablecoinChips.contains("XAUT"), "XAUT must never be grouped with stablecoins");
        assertEquals(List.of("XAUT"), goldChips);
        assertEquals(13, depositNetworks.size());

        // NEAR and SUI marked deposit-only; TON is not
        assertEquals("true", findByAttr(networksGroup, "data-paymos-network", "NEAR").getAttribute("data-paymos-deposit-only"));
        assertEquals("true", findByAttr(networksGroup, "data-paymos-network", "SUI").getAttribute("data-paymos-deposit-only"));
        assertNull(findByAttr(networksGroup, "data-paymos-network", "TON").getAttribute("data-paymos-deposit-only"));

        // Switching scope to Payment Channels & withdrawals shows 11 networks (excluding NEAR and SUI)
        badge.setNetworkScope(PaymosAcceptedAssetsBadge.NetworkScope.PAYMENT_CHANNELS_AND_WITHDRAWALS);
        List<String> payoutNetworks = collectAttrValues(networksGroup, "data-paymos-network");
        assertEquals(11, payoutNetworks.size());
        assertFalse(payoutNetworks.contains("NEAR"));
        assertFalse(payoutNetworks.contains("SUI"));

        // Zero external resource tags (no img, script, link, iframe)
        for (Element node : collectElements(root)) {
            if (node.isTextNode()) {
                continue;
            }
            String tag = node.getTag().toLowerCase();
            assertFalse(List.of("img", "script", "link", "iframe").contains(tag));
        }
    }

    @Test
    void checkoutDialogSupportsAllNineInvoiceStatusesAndRejectsSecrets() {
        PaymosCheckoutDialog dialog = new PaymosCheckoutDialog(
                VALID_FULL_URL, "47.00", "USD", PaymosCatalog.InvoiceStatus.AWAITING_CLIENT);

        assertEquals(VALID_FULL_URL, dialog.getPaymentUrl());
        assertEquals("47.00 USD", dialog.getFormattedAmount());
        assertEquals("light", dialog.getElement().getAttribute("data-paymos-theme"));

        dialog.setInvoiceReference("Order #1042");
        assertEquals("Order #1042", dialog.getInvoiceReference());

        for (PaymosCatalog.InvoiceStatus status : PaymosCatalog.InvoiceStatus.values()) {
            dialog.setStatus(status);
            assertEquals(status, dialog.getStatus());
            Element statusEl = findByAttr(dialog.getElement(), "data-paymos-field", "status");
            assertEquals(status.wireValue(), statusEl.getAttribute("data-paymos-status"));
            assertEquals(Boolean.toString(status.isTerminal()), statusEl.getAttribute("data-paymos-terminal"));
            assertEquals(Boolean.toString(status.isPaid()), statusEl.getAttribute("data-paymos-paid"));
            assertEquals("status", statusEl.getAttribute("role"));
            assertEquals(status.displayLabel(), statusEl.getText());
        }

        // Theme propagates to dialog, button, and badge
        dialog.setTheme(PaymosTheme.DARK);
        assertEquals("dark", dialog.getElement().getAttribute("data-paymos-theme"));
        assertEquals("dark", dialog.getCheckoutButton().getElement().getAttribute("data-paymos-theme"));
        assertEquals("dark", dialog.getAcceptedAssetsBadge().getElement().getAttribute("data-paymos-theme"));

        // Rejects invalid URLs, invalid amounts, and embedded credentials
        assertThrows(IllegalArgumentException.class, () -> dialog.setPaymentUrl("https://evil.example/invoice/inv_1"));
        assertThrows(IllegalArgumentException.class, () -> dialog.setAmount("10.5", "JPY"));
        assertThrows(IllegalArgumentException.class, () -> dialog.setInvoiceReference("sk_live_secret1"));
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosCheckoutDialog(VALID_FULL_URL, "10.00", "USD",
                        PaymosCatalog.InvoiceStatus.PAID, "Title pk_test_abc1"));

        // M3: Overridden setHeaderTitle enforces safe text and rejects secrets/controls
        dialog.setHeaderTitle("Updated Checkout Title");
        assertEquals("Updated Checkout Title", dialog.getHeaderTitle());
        assertThrows(IllegalArgumentException.class, () -> dialog.setHeaderTitle("Secret sk_test_abc12"));
        assertThrows(IllegalArgumentException.class, () -> dialog.setHeaderTitle("Bad\nTitle"));
        assertThrows(IllegalArgumentException.class, () -> dialog.setHeaderTitle("   "));
        assertEquals("Updated Checkout Title", dialog.getHeaderTitle());

        // L3: Synchronized dialog setters keep button and summary aligned
        dialog.setAmount("1000", "JPY")
                .setCheckoutButtonLabel("Complete Payment")
                .setCheckoutOpenInNewTab(false)
                .setCheckoutAriaLabel("Pay invoice now");
        assertEquals("1000 JPY", dialog.getFormattedAmount());
        assertEquals("1000 JPY", dialog.getCheckoutButton().getFormattedAmount());
        assertEquals("Complete Payment", dialog.getCheckoutButtonLabel());
        assertFalse(dialog.isCheckoutOpenInNewTab());
        assertEquals("Pay invoice now", dialog.getCheckoutAriaLabel());
    }

    private static List<Element> collectElements(Element root) {
        List<Element> out = new ArrayList<>();
        out.add(root);
        root.getChildren().forEach(child -> out.addAll(collectElements(child)));
        return out;
    }

    private static Element findByAttr(Element root, String attr, String value) {
        return collectElements(root).stream()
                .filter(e -> !e.isTextNode() && value.equals(e.getAttribute(attr)))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Element not found with " + attr + "=" + value));
    }

    private static List<String> collectAttrValues(Element root, String attr) {
        List<String> values = new ArrayList<>();
        for (Element e : collectElements(root)) {
            if (e.isTextNode()) {
                continue;
            }
            String v = e.getAttribute(attr);
            if (v != null) {
                values.add(v);
            }
        }
        return values;
    }
}
