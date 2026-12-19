package org.vaadin.addons.paymos;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Immutable Paymos Merchant API v1 constants, invoice lifecycle statuses, asset and network
 * catalogs, 45 ISO 4217 fiat currency minor units, and 18 canonical webhook event types.
 *
 * <p>Paymos is a custodial crypto payment processor with unified double-entry merchant balances
 * per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or KYB
 * gating Sandbox or Production at sign-up. It accepts 4 stablecoins ({@code USDT}, {@code USDC},
 * {@code USD1}, {@code DAI}; 2 invoice decimal places) and 1 gold-backed asset ({@code XAUT};
 * 6 invoice decimal places, strictly separate from stablecoins) across 13 mainnet invoice deposit
 * networks (11 Payment Channel and withdrawal networks; {@code NEAR} and {@code SUI} are
 * deposit-only), invoicing in 45 ISO 4217 fiat currencies or supported crypto assets, with a 1.0%
 * standard incoming processing fee (down to 0.3% on request for high-volume merchants) and 0%
 * Paymos withdrawal commission (disclosed subsidised network fee only).
 */
public final class PaymosCatalog {

    /** Single shared Merchant API origin for both Production and Sandbox (selected by API key prefix). */
    public static final String API_BASE_URL = "https://api.paymos.io";

    /** Canonical Merchant API hostname. */
    public static final String API_HOST = "api.paymos.io";

    /** Paymos Merchant Dashboard URL. */
    public static final String DASHBOARD_URL = "https://app.paymos.io";

    /** Canonical hosted checkout URL prefix ({@code https://checkout.paymos.io/invoice/{invoice_id}}). */
    public static final String CHECKOUT_BASE_URL = "https://checkout.paymos.io/invoice/";

    /** Canonical short checkout URL prefix ({@code https://pay.paymos.io/i/{invoice_id}}). */
    public static final String SHORT_CHECKOUT_BASE_URL = "https://pay.paymos.io/i/";

    /** Canonical Paymos RFC 9457 error documentation base URL. */
    public static final String ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes";

    /** Canonical HTTP Authorization header name. */
    public static final String AUTHORIZATION_HEADER = "Authorization";

    /** Canonical Authorization scheme prefix ({@code HMAC-SHA256 {api_key}:{base64}}). */
    public static final String AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 ";

    /** Canonical request Unix timestamp HTTP header name. */
    public static final String REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp";

    /** Canonical webhook signature HTTP header name. */
    public static final String WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Add-on semantic version matching {@code pom.xml}. */
    public static final String ADDON_VERSION = "1.0.0";

    /** Canonical User-Agent string for Paymos Vaadin Flow integrations. */
    public static final String USER_AGENT = "paymos-vaadin-flow/" + ADDON_VERSION;

    /** Maximum positive Unix timestamp in seconds accepted by request signing and webhooks (12 digits). */
    public static final long MAX_UNIX_TIMESTAMP = 999_999_999_999L;

    /** Default webhook replay protection tolerance window in seconds (5 minutes). */
    public static final long DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300L;

    /** Minimum allowed webhook replay tolerance window in seconds (0 = exact timestamp match). */
    public static final long MIN_WEBHOOK_TOLERANCE_SECONDS = 0L;

    /** Maximum allowed webhook replay tolerance window in seconds (24 hours). */
    public static final long MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400L;

    /** Maximum accepted raw webhook payload size in bytes (1 MiB). */
    public static final int MAX_WEBHOOK_PAYLOAD_BYTES = 1024 * 1024;

    /** Maximum accepted {@code X-Webhook-Signature} header size in UTF-8 bytes. */
    public static final int MAX_WEBHOOK_HEADER_BYTES = 4096;

    /** Maximum RFC 9457 error body size in bytes (1 MiB). */
    public static final int MAX_PROBLEM_BODY_BYTES = 1024 * 1024;

    /** Standard incoming processing fee percentage. */
    public static final String STANDARD_INCOMING_FEE_PERCENT = "1.0";

    /** High-volume incoming processing fee percentage available on request. */
    public static final String HIGH_VOLUME_INCOMING_FEE_PERCENT = "0.3";

    /** Paymos withdrawal commission percentage (disclosed subsidised network fee only). */
    public static final String PAYMOS_WITHDRAWAL_COMMISSION_PERCENT = "0";

    /** Canonical positive decimal syntax rejecting leading zeros (for example {@code "010.00"}). */
    private static final Pattern STRICT_DECIMAL_PATTERN =
            Pattern.compile("\\A(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?\\z");

    /** Exact 9 canonical Paymos invoice lifecycle statuses. */
    public enum InvoiceStatus {
        /** Invoice created; waiting for payer to select asset and network. */
        AWAITING_CLIENT("awaiting_client", "Awaiting client", false, false),
        /** Deposit address assigned; waiting for incoming on-chain transfer. */
        AWAITING_PAYMENT("awaiting_payment", "Awaiting payment", false, false),
        /** On-chain transfer detected; waiting for network confirmations. */
        CONFIRMING("confirming", "Confirming", false, false),
        /** Partial payment received; invoice still accepts remaining amount before deadline. */
        UNDERPAID_WAITING("underpaid_waiting", "Underpaid (waiting)", false, false),
        /** Invoice paid in full and credited to the merchant balance. */
        PAID("paid", "Paid", true, true),
        /** Invoice overpaid and credited in full to the merchant balance. */
        PAID_OVER("paid_over", "Paid (overpaid)", true, true),
        /** Invoice deadline elapsed with less than the expected amount received. */
        UNDERPAID("underpaid", "Underpaid", true, false),
        /** Invoice deadline elapsed with no qualifying payment confirmed. */
        EXPIRED("expired", "Expired", true, false),
        /** Invoice cancelled by the merchant before settlement. */
        CANCELLED("cancelled", "Cancelled", true, false);

        private final String wireValue;
        private final String displayLabel;
        private final boolean terminal;
        private final boolean paid;

        InvoiceStatus(String wireValue, String displayLabel, boolean terminal, boolean paid) {
            this.wireValue = wireValue;
            this.displayLabel = displayLabel;
            this.terminal = terminal;
            this.paid = paid;
        }

        /**
         * Returns the exact lowercase snake_case wire value emitted by the Paymos API.
         *
         * @return canonical wire value
         */
        public String wireValue() {
            return wireValue;
        }

        /**
         * Returns a clean human-readable display label suitable for Vaadin UI badges.
         *
         * @return human-readable status label
         */
        public String displayLabel() {
            return displayLabel;
        }

        /**
         * Returns {@code true} if this status represents a terminal invoice state.
         *
         * @return {@code true} when terminal
         */
        public boolean isTerminal() {
            return terminal;
        }

        /**
         * Returns {@code true} if the invoice is paid ({@link #PAID} or {@link #PAID_OVER}).
         *
         * @return {@code true} when paid
         */
        public boolean isPaid() {
            return paid;
        }

        /**
         * Parses a wire status value case-insensitively after rejecting control characters and
         * unpaired UTF-16 surrogates.
         *
         * @param value candidate wire status string
         * @return matching {@link InvoiceStatus}, or {@code null} if unknown or invalid
         */
        public static InvoiceStatus fromWireValue(String value) {
            if (value == null
                    || PaymosRedactor.containsControlChar(value)
                    || PaymosRedactor.containsUnpairedSurrogate(value)
                    || value.isBlank()) {
                return null;
            }
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            for (InvoiceStatus status : values()) {
                if (status.wireValue.equals(normalized)) {
                    return status;
                }
            }
            return null;
        }
    }

    /**
     * Supported Paymos settlement crypto asset metadata.
     *
     * @param symbol asset ticker symbol (for example {@code USDT} or {@code XAUT})
     * @param category asset category ({@code Stablecoin} or {@code Gold-backed asset})
     * @param invoiceDecimals maximum invoice decimal precision ({@code 2} for stablecoins, {@code 6} for {@code XAUT})
     * @param description human-readable asset description
     */
    public record SupportedAsset(String symbol, String category, int invoiceDecimals, String description) {
        /**
         * Validates non-null fields for a supported Paymos crypto asset.
         *
         * @param symbol asset ticker symbol
         * @param category asset category
         * @param invoiceDecimals maximum invoice decimal precision
         * @param description human-readable asset description
         */
        public SupportedAsset {
            Objects.requireNonNull(symbol, "symbol");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /**
     * Supported Paymos mainnet blockchain network metadata.
     *
     * @param code canonical API wire code (for example {@code TRC20}, {@code TON}, {@code NEAR})
     * @param displayName human-readable mainnet network name
     * @param invoiceDepositsEnabled {@code true} when invoice deposits are supported on this network
     * @param paymentChannelsEnabled {@code true} when Payment Channels are supported on this network
     * @param withdrawalsEnabled {@code true} when merchant withdrawals are supported on this network
     */
    public record SupportedNetwork(
            String code,
            String displayName,
            boolean invoiceDepositsEnabled,
            boolean paymentChannelsEnabled,
            boolean withdrawalsEnabled
    ) {
        /**
         * Validates non-null code and display name for a supported mainnet network.
         *
         * @param code canonical API wire code
         * @param displayName human-readable mainnet network name
         * @param invoiceDepositsEnabled whether invoice deposits are enabled
         * @param paymentChannelsEnabled whether Payment Channels are enabled
         * @param withdrawalsEnabled whether withdrawals are enabled
         */
        public SupportedNetwork {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(displayName, "displayName");
        }

        /**
         * Returns {@code true} when this network supports invoice deposits only (not Payment Channels or withdrawals).
         *
         * @return {@code true} for deposit-only networks ({@code NEAR}, {@code SUI})
         */
        public boolean isDepositOnly() {
            return invoiceDepositsEnabled && !paymentChannelsEnabled && !withdrawalsEnabled;
        }
    }

    /** The 4 supported stablecoins (2 invoice decimal places). */
    public static final List<String> STABLECOINS = List.of("USDT", "USDC", "USD1", "DAI");

    /** The 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins). */
    public static final List<String> GOLD_BACKED_ASSETS = List.of("XAUT");

    /** All 5 supported settlement assets: 4 stablecoins (2dp) and 1 gold-backed asset ({@code XAUT}, 6dp). */
    public static final List<SupportedAsset> SUPPORTED_ASSETS = List.of(
            new SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
            new SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
            new SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
            new SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
            new SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed asset)")
    );

    /** Invoice decimal precision for each of the 5 supported crypto assets. */
    public static final Map<String, Integer> CRYPTO_ASSET_DECIMALS = Map.of(
            "USDT", 2,
            "USDC", 2,
            "USD1", 2,
            "DAI", 2,
            "XAUT", 6
    );

    /**
     * All 13 supported mainnet invoice deposit networks (11 Payment Channel and withdrawal networks;
     * {@code NEAR} and {@code SUI} are deposit-only).
     */
    public static final List<SupportedNetwork> SUPPORTED_NETWORKS = List.of(
            new SupportedNetwork("TRC20", "Tron", true, true, true),
            new SupportedNetwork("ERC20", "Ethereum", true, true, true),
            new SupportedNetwork("BEP20", "BNB Smart Chain", true, true, true),
            new SupportedNetwork("POLYGON", "Polygon", true, true, true),
            new SupportedNetwork("ARBITRUM", "Arbitrum", true, true, true),
            new SupportedNetwork("OPTIMISM", "Optimism", true, true, true),
            new SupportedNetwork("BASE", "Base", true, true, true),
            new SupportedNetwork("TON", "TON", true, true, true),
            new SupportedNetwork("AVAX", "Avalanche", true, true, true),
            new SupportedNetwork("SOL", "Solana", true, true, true),
            new SupportedNetwork("NEAR", "NEAR", true, false, false),
            new SupportedNetwork("SUI", "Sui", true, false, false),
            new SupportedNetwork("PLASMA", "Plasma", true, true, true)
    );

    /** Canonical wire codes of all 13 mainnet invoice deposit networks. */
    public static final List<String> INVOICE_DEPOSIT_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet Payment Channel networks ({@code NEAR} and {@code SUI} excluded). */
    public static final List<String> PAYMENT_CHANNEL_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet withdrawal networks ({@code NEAR} and {@code SUI} excluded). */
    public static final List<String> WITHDRAWAL_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "PLASMA"
    );

    /** Deposit-only networks that do not support Payment Channels or withdrawals ({@code NEAR} and {@code SUI}). */
    public static final List<String> DEPOSIT_ONLY_NETWORKS = List.of("NEAR", "SUI");

    /** All 45 supported ISO 4217 fiat invoicing currencies mapped to exact minor-unit decimal precision. */
    public static final Map<String, Integer> FIAT_CURRENCIES;

    static {
        Map<String, Integer> fiats = new LinkedHashMap<>();
        String[] twoDecimal = {
                "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
                "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
                "RUB", "UAH", "GEL",
                "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
                "BRL", "MXN", "ARS",
                "TRY", "AED", "ILS", "NGN", "ZAR",
                "BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
        };
        for (String code : twoDecimal) {
            fiats.put(code, 2);
        }
        for (String code : new String[]{"JPY", "KRW", "VND", "CLP"}) {
            fiats.put(code, 0);
        }
        for (String code : new String[]{"BHD", "KWD"}) {
            fiats.put(code, 3);
        }
        FIAT_CURRENCIES = Collections.unmodifiableMap(fiats);
    }

    /** Canonical invoice webhook event types (9). */
    public static final List<String> INVOICE_WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late"
    );

    /** Canonical withdrawal webhook event types (6). */
    public static final List<String> WITHDRAWAL_WEBHOOK_EVENTS = List.of(
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound"
    );

    /** Canonical payment channel deposit webhook event types (3). */
    public static final List<String> PAYMENT_CHANNEL_WEBHOOK_EVENTS = List.of(
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    /** All 18 canonical Paymos webhook event types. */
    public static final List<String> WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late",
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound",
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    /** Canonical HTTP status to contract error category mapping from {@code contract.json}. */
    public static final Map<Integer, String> HTTP_ERROR_CATEGORIES = Map.of(
            400, "validation",
            401, "authentication",
            403, "permission",
            404, "not_found",
            409, "conflict",
            410, "gone",
            429, "rate_limit",
            500, "server",
            503, "unavailable"
    );

    private static final Set<String> STABLECOIN_SET = Set.copyOf(STABLECOINS);
    private static final Set<String> GOLD_BACKED_SET = Set.copyOf(GOLD_BACKED_ASSETS);
    private static final Set<String> INVOICE_DEPOSIT_NETWORK_SET = Set.copyOf(INVOICE_DEPOSIT_NETWORKS);
    private static final Set<String> PAYMENT_CHANNEL_NETWORK_SET = Set.copyOf(PAYMENT_CHANNEL_NETWORKS);
    private static final Set<String> WITHDRAWAL_NETWORK_SET = Set.copyOf(WITHDRAWAL_NETWORKS);
    private static final Set<String> DEPOSIT_ONLY_NETWORK_SET = Set.copyOf(DEPOSIT_ONLY_NETWORKS);
    private static final Set<String> WEBHOOK_EVENT_SET = Set.copyOf(WEBHOOK_EVENTS);

    private PaymosCatalog() {
    }

    /**
     * Returns {@code true} if {@code symbol} is one of the 4 supported stablecoins
     * ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI}). Never returns {@code true} for {@code XAUT}.
     *
     * @param symbol candidate asset symbol
     * @return {@code true} when {@code symbol} is a supported stablecoin
     */
    public static boolean isStablecoin(String symbol) {
        return isCleanToken(symbol) && STABLECOIN_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code symbol} is the gold-backed asset {@code XAUT}.
     *
     * @param symbol candidate asset symbol
     * @return {@code true} when {@code symbol} is {@code XAUT}
     */
    public static boolean isGoldBackedAsset(String symbol) {
        return isCleanToken(symbol) && GOLD_BACKED_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code symbol} is any of the 5 supported Paymos crypto settlement assets.
     *
     * @param symbol candidate asset symbol
     * @return {@code true} when supported
     */
    public static boolean isCryptoAsset(String symbol) {
        return isCleanToken(symbol) && CRYPTO_ASSET_DECIMALS.containsKey(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code code} is one of the 45 supported ISO 4217 fiat invoicing currencies.
     *
     * @param code candidate ISO 4217 currency code
     * @return {@code true} when supported
     */
    public static boolean isFiatCurrency(String code) {
        return isCleanToken(code) && FIAT_CURRENCIES.containsKey(code.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code code} is a supported Paymos invoice currency (45 fiats, 4 stablecoins, or {@code XAUT}).
     *
     * @param code candidate currency code
     * @return {@code true} when supported for invoicing
     */
    public static boolean isSupportedInvoiceCurrency(String code) {
        return isCryptoAsset(code) || isFiatCurrency(code);
    }

    /**
     * Normalizes a supported invoice currency code to uppercase after strict validation.
     *
     * @param currency candidate currency code
     * @return canonical uppercase currency code
     * @throws IllegalArgumentException if the currency is missing, malformed, or unsupported
     */
    public static String normalizeCurrency(String currency) {
        getCurrencyDecimals(currency);
        return currency.trim().toUpperCase(Locale.ROOT);
    }

    /**
     * Returns the exact maximum decimal places for a supported Paymos invoice currency.
     *
     * @param currency ISO 4217 fiat code or supported crypto asset symbol
     * @return {@code 0}, {@code 2}, {@code 3}, or {@code 6}
     * @throws IllegalArgumentException if {@code currency} is null, blank, contains disallowed characters, or is unsupported
     */
    public static int getCurrencyDecimals(String currency) {
        if (currency == null) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        if (PaymosRedactor.containsControlChar(currency) || PaymosRedactor.containsUnpairedSurrogate(currency)) {
            throw new IllegalArgumentException("Currency code must not contain control characters or unpaired surrogates.");
        }
        if (currency.isBlank()) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        String normalized = currency.trim().toUpperCase(Locale.ROOT);
        Integer crypto = CRYPTO_ASSET_DECIMALS.get(normalized);
        if (crypto != null) {
            return crypto;
        }
        Integer fiat = FIAT_CURRENCIES.get(normalized);
        if (fiat != null) {
            return fiat;
        }
        throw new IllegalArgumentException("Unsupported Paymos currency.");
    }

    /**
     * Validates a positive canonical decimal invoice amount against the currency's exact minor-unit limit.
     *
     * @param rawAmount positive decimal string (for example {@code "47.00"}, {@code "1000"}, or {@code "0.125000"})
     * @param currency supported ISO 4217 fiat code or crypto asset symbol
     * @return trimmed validated amount string
     * @throws IllegalArgumentException if the amount or currency is invalid or exceeds minor-unit precision
     */
    public static String validateInvoiceAmount(String rawAmount, String currency) {
        int maxDecimals = getCurrencyDecimals(currency);
        if (rawAmount == null) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        if (PaymosRedactor.containsControlChar(rawAmount) || PaymosRedactor.containsUnpairedSurrogate(rawAmount)) {
            throw new IllegalArgumentException("Invoice amount must not contain control characters or unpaired surrogates.");
        }
        if (rawAmount.isBlank()) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        String trimmed = rawAmount.trim();
        if (!STRICT_DECIMAL_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    "Amount must be a canonical positive decimal number without leading zeros (for example 10.00).");
        }
        int dot = trimmed.indexOf('.');
        int decimals = dot < 0 ? 0 : trimmed.length() - dot - 1;
        if (decimals > maxDecimals) {
            throw new IllegalArgumentException(
                    "Currency " + currency.trim().toUpperCase(Locale.ROOT)
                            + " supports at most " + maxDecimals + " decimal places.");
        }
        BigDecimal parsed = new BigDecimal(trimmed);
        if (parsed.compareTo(BigDecimal.ZERO) <= 0) {
            throw new IllegalArgumentException("Invoice amount must be greater than zero.");
        }
        return trimmed;
    }

    /**
     * Validates and formats an invoice amount with exact currency minor-unit padding (for example
     * {@code "47.00 USD"}, {@code "1000 JPY"}, {@code "1.500 KWD"}, {@code "0.250000 XAUT"}).
     *
     * @param rawAmount positive decimal string
     * @param currency supported ISO 4217 fiat code or crypto asset symbol
     * @return canonical formatted display string {@code "<amount> <CURRENCY>"}
     * @throws IllegalArgumentException if amount or currency is invalid
     */
    public static String formatInvoiceAmount(String rawAmount, String currency) {
        String validAmount = validateInvoiceAmount(rawAmount, currency);
        int decimals = getCurrencyDecimals(currency);
        String normalizedCurrency = currency.trim().toUpperCase(Locale.ROOT);
        BigDecimal scaled = new BigDecimal(validAmount).setScale(decimals, RoundingMode.UNNECESSARY);
        return scaled.toPlainString() + " " + normalizedCurrency;
    }

    /**
     * Returns {@code true} if {@code network} is one of the 13 supported invoice deposit networks.
     *
     * @param network candidate network wire code
     * @return {@code true} when supported for invoice deposits
     */
    public static boolean isInvoiceDepositNetwork(String network) {
        return isCleanToken(network) && INVOICE_DEPOSIT_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code network} is one of the 11 supported Payment Channel networks.
     *
     * @param network candidate network wire code
     * @return {@code true} when supported for Payment Channels
     */
    public static boolean isPaymentChannelNetwork(String network) {
        return isCleanToken(network) && PAYMENT_CHANNEL_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code network} is one of the 11 supported withdrawal networks.
     *
     * @param network candidate network wire code
     * @return {@code true} when supported for merchant withdrawals
     */
    public static boolean isWithdrawalNetwork(String network) {
        return isCleanToken(network) && WITHDRAWAL_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code network} is a deposit-only network ({@code NEAR} or {@code SUI}).
     *
     * @param network candidate network wire code
     * @return {@code true} for {@code NEAR} and {@code SUI}
     */
    public static boolean isDepositOnlyNetwork(String network) {
        return isCleanToken(network) && DEPOSIT_ONLY_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code eventType} is one of the 18 canonical Paymos webhook event types.
     *
     * @param eventType candidate webhook event type
     * @return {@code true} when canonical
     */
    public static boolean isWebhookEventType(String eventType) {
        return isCleanToken(eventType) && WEBHOOK_EVENT_SET.contains(eventType.trim());
    }

    /**
     * Maps an HTTP status code to its canonical Paymos contract error category, or {@code null} if unmapped.
     *
     * @param httpStatus HTTP status code
     * @return contract error category or {@code null}
     */
    public static String httpErrorCategory(int httpStatus) {
        return HTTP_ERROR_CATEGORIES.get(httpStatus);
    }

    private static boolean isCleanToken(String value) {
        return value != null
                && !PaymosRedactor.containsControlChar(value)
                && !PaymosRedactor.containsUnpairedSurrogate(value);
    }
}
