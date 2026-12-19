package org.vaadin.addons.paymos;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests canonical {@link PaymosCatalog} product facts and hostile {@link PaymosCheckoutUrl} validation.
 */
final class PaymosCatalogAndUrlTest {

    @Test
    void stablecoinsAreStrictlySeparateFromGoldBackedXaut() {
        assertEquals(List.of("USDT", "USDC", "USD1", "DAI"), PaymosCatalog.STABLECOINS);
        assertEquals(List.of("XAUT"), PaymosCatalog.GOLD_BACKED_ASSETS);
        assertEquals(5, PaymosCatalog.SUPPORTED_ASSETS.size());

        for (String sc : PaymosCatalog.STABLECOINS) {
            assertTrue(PaymosCatalog.isStablecoin(sc));
            assertFalse(PaymosCatalog.isGoldBackedAsset(sc));
            assertTrue(PaymosCatalog.isCryptoAsset(sc));
            assertEquals(2, PaymosCatalog.getCurrencyDecimals(sc));
        }

        assertFalse(PaymosCatalog.isStablecoin("XAUT"));
        assertTrue(PaymosCatalog.isGoldBackedAsset("XAUT"));
        assertTrue(PaymosCatalog.isCryptoAsset("XAUT"));
        assertEquals(6, PaymosCatalog.getCurrencyDecimals("XAUT"));
    }

    @Test
    void networksSeparate13InvoiceDepositsFrom11PaymentChannelAndWithdrawalNetworks() {
        assertEquals(13, PaymosCatalog.INVOICE_DEPOSIT_NETWORKS.size());
        assertEquals(11, PaymosCatalog.PAYMENT_CHANNEL_NETWORKS.size());
        assertEquals(11, PaymosCatalog.WITHDRAWAL_NETWORKS.size());
        assertEquals(List.of("NEAR", "SUI"), PaymosCatalog.DEPOSIT_ONLY_NETWORKS);

        for (String net : PaymosCatalog.INVOICE_DEPOSIT_NETWORKS) {
            assertTrue(PaymosCatalog.isInvoiceDepositNetwork(net));
        }
        assertFalse(PaymosCatalog.isPaymentChannelNetwork("NEAR"));
        assertFalse(PaymosCatalog.isPaymentChannelNetwork("SUI"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("NEAR"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("SUI"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("NEAR"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("SUI"));
        assertTrue(PaymosCatalog.isWithdrawalNetwork("PLASMA"));
        assertTrue(PaymosCatalog.isPaymentChannelNetwork("TON"));
    }

    @Test
    void fortyFiveIso4217FiatsHaveExactMinorUnits() {
        assertEquals(45, PaymosCatalog.FIAT_CURRENCIES.size());
        long zeroDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 0).count();
        long twoDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 2).count();
        long threeDp = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 3).count();

        assertEquals(4, zeroDp);
        assertEquals(39, twoDp);
        assertEquals(2, threeDp);

        for (String z : List.of("JPY", "KRW", "VND", "CLP")) {
            assertEquals(0, PaymosCatalog.getCurrencyDecimals(z));
        }
        for (String t : List.of("BHD", "KWD")) {
            assertEquals(3, PaymosCatalog.getCurrencyDecimals(t));
        }
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("USD"));
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("EUR"));

        assertEquals("1000 JPY", PaymosCatalog.formatInvoiceAmount("1000", "jpy"));
        assertEquals("1.500 KWD", PaymosCatalog.formatInvoiceAmount("1.5", "KWD"));
        assertEquals("47.00 USD", PaymosCatalog.formatInvoiceAmount("47", "USD"));
        assertEquals("0.125000 XAUT", PaymosCatalog.formatInvoiceAmount("0.125", "XAUT"));

        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("10.5", "JPY"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("1.2345", "KWD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("10.123", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("0.1234567", "XAUT"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("010.00", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("0.00", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("-5.00", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("10.00", "BTC"));
    }

    @Test
    void nineInvoiceStatusesAndEighteenWebhookEventsMatchCanon() {
        assertEquals(9, PaymosCatalog.InvoiceStatus.values().length);
        assertEquals(18, PaymosCatalog.WEBHOOK_EVENTS.size());
        assertEquals(9, PaymosCatalog.INVOICE_WEBHOOK_EVENTS.size());
        assertEquals(6, PaymosCatalog.WITHDRAWAL_WEBHOOK_EVENTS.size());
        assertEquals(3, PaymosCatalog.PAYMENT_CHANNEL_WEBHOOK_EVENTS.size());

        for (PaymosCatalog.InvoiceStatus st : PaymosCatalog.InvoiceStatus.values()) {
            assertEquals(st, PaymosCatalog.InvoiceStatus.fromWireValue(st.wireValue()));
        }
        assertNull(PaymosCatalog.InvoiceStatus.fromWireValue("unknown_status"));
        assertNull(PaymosCatalog.InvoiceStatus.fromWireValue("paid\n"));
        assertTrue(PaymosCatalog.isWebhookEventType("invoice.paid_late"));
        assertTrue(PaymosCatalog.isWebhookEventType("withdrawal.completion_rewound"));
        assertTrue(PaymosCatalog.isWebhookEventType("payment_channel.deposit.confirmed"));
        assertFalse(PaymosCatalog.isWebhookEventType("invoice.unknown"));
    }

    @Test
    void validHostedCheckoutUrlsPassAllowlist() {
        URI full = PaymosCheckoutUrl.validate("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX");
        assertEquals("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX", full.toASCIIString());
        assertEquals("inv_74BPZFhr9qy9Uz2fbRkdJX", PaymosCheckoutUrl.extractInvoiceId(full.toASCIIString()));

        URI shortUrl = PaymosCheckoutUrl.validate("https://pay.paymos.io/i/inv-prod_123");
        assertEquals("https://pay.paymos.io/i/inv-prod_123", shortUrl.toASCIIString());
        assertEquals("inv-prod_123", PaymosCheckoutUrl.extractInvoiceId(shortUrl.toASCIIString()));

        assertEquals("https://checkout.paymos.io/invoice/inv_abc", PaymosCheckoutUrl.buildInvoiceUrl("inv_abc"));
        assertEquals("https://pay.paymos.io/i/inv_abc", PaymosCheckoutUrl.buildShortInvoiceUrl("inv_abc"));
        assertTrue(PaymosCheckoutUrl.isValid("https://pay.paymos.io/i/inv_1"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            "http://checkout.paymos.io/invoice/inv_1",
            "HTTPS://checkout.paymos.io/invoice/inv_1",
            "https://CHECKOUT.PAYMOS.IO/invoice/inv_1",
            "https://checkout.paymos.io:443/invoice/inv_1",
            "https://pay.paymos.io:443/i/inv_1",
            "https://checkout.paymos.io./invoice/inv_1",
            "https://pay.paymos.io./i/inv_1",
            "https://user@checkout.paymos.io/invoice/inv_1",
            "https://user:pass@pay.paymos.io/i/inv_1",
            "https://checkout.paymos.io/invoice/inv_1?next=https://evil.example",
            "https://checkout.paymos.io/invoice/inv_1#frag",
            "https://checkout.paymos.io/invoice/inv%2e%2e1",
            "https://checkout.paymos.io/invoice/..",
            "https://checkout.paymos.io/invoice/inv_1/../admin",
            "https://checkout.paymos.io/invoice/inv_1/",
            "https://checkout.paymos.io/invoice/inv_1/extra",
            "https://checkout.paymos.io/i/inv_1",
            "https://pay.paymos.io/invoice/inv_1",
            "https://api.paymos.io/v1/invoices",
            "https://checkout.paymos.io.evil.example/invoice/inv_1",
            "https://checkout.paymos.io/invoice/inv_sk_test_leak123",
            "https://pay.paymos.io/i/pk_live_abc123",
            "https://pay.paymos.io/i/whsec_abc123",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://checkout.paymos.io/invoice/inv_1\nX-Injected: true",
            "https://checkout.paymos.io/invoice/inv_1\\evil"
    })
    void hostileHostedCheckoutUrlsAreRejected(String badUrl) {
        assertFalse(PaymosCheckoutUrl.isValid(badUrl), "Must reject: " + badUrl);
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validate(badUrl));
    }

    @Test
    void apexDomainPathsAreRejectedAsCheckoutUrls() {
        String apexShort = "https://" + "paymos.io" + "/i/inv_1";
        String apexPay = "https://" + "paymos.io" + "/pay/inv_1";
        assertFalse(PaymosCheckoutUrl.isValid(apexShort));
        assertFalse(PaymosCheckoutUrl.isValid(apexPay));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validate(apexShort));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validate(apexPay));
    }

    @Test
    void apiOriginIsStrictlyLockedToApiPaymosIo() {
        assertEquals("https://api.paymos.io", PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io"));
        assertEquals("https://api.paymos.io", PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io/"));
        String fakeHost = "https://" + "sandbox" + ".paymos.io";
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin(fakeHost));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://api.paymos.io"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io:443"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io/v1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://127.0.0.1:8080"));
    }
}
