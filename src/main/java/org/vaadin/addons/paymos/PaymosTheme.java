package org.vaadin.addons.paymos;

/**
 * Visual color theme applied to Paymos Vaadin Flow UI components via the
 * {@code data-paymos-theme} DOM attribute and inline component styles.
 */
public enum PaymosTheme {

    /** Light surface theme ({@code data-paymos-theme="light"}). */
    LIGHT("light"),

    /** Dark surface theme ({@code data-paymos-theme="dark"}). */
    DARK("dark");

    private final String attributeValue;

    PaymosTheme(String attributeValue) {
        this.attributeValue = attributeValue;
    }

    /**
     * Returns the canonical lowercase value placed in {@code data-paymos-theme}.
     *
     * @return {@code "light"} or {@code "dark"}
     */
    public String attributeValue() {
        return attributeValue;
    }
}
