package org.vaadin.addons.paymos;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

/**
 * Hardened unsigned JDK 17 {@link HttpClient} client for {@code GET https://api.paymos.io/v1/time}.
 *
 * <p>{@code GET /v1/time} is anonymous ({@code .AllowAnonymous()}) on the Paymos Merchant API, so
 * this client NEVER sends {@code Authorization} or {@code X-Request-Timestamp} headers and never
 * accepts API keys or signing secrets. It enforces:
 * <ul>
 *   <li>Single locked production origin {@code https://api.paymos.io}</li>
 *   <li>{@link HttpClient.Redirect#NEVER} (redirects fail closed)</li>
 *   <li>TLS 1.2+ with explicit HTTPS hostname verification</li>
 *   <li>Bounded streaming response size cap and strict end-to-end timeout</li>
 *   <li>Strict RFC 8259 JSON parsing and {@code server_time} int64 range validation</li>
 *   <li>Zero raw exception message leaks</li>
 * </ul>
 */
public final class PaymosServerTimeClient {

    /** Canonical Paymos server time endpoint path. */
    public static final String TIME_PATH = "/v1/time";

    /** Default per-request HTTP timeout (10 seconds). */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);

    /** Maximum permitted per-request timeout (60 seconds). */
    public static final Duration MAX_TIMEOUT = Duration.ofSeconds(60);

    /** Default maximum response body size in bytes (16 KiB). */
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024;

    /** Minimum configurable response size limit in bytes. */
    public static final int MIN_MAX_RESPONSE_BYTES = 64;

    /** Maximum configurable response size limit in bytes (1 MiB). */
    public static final int MAX_CONFIGURABLE_RESPONSE_BYTES = 1024 * 1024;

    /** Lower bound for a valid {@code server_time} Unix seconds value (2020-01-01T00:00:00Z). */
    public static final long MIN_SERVER_TIME_SECONDS = 1_577_836_800L;

    /** Upper bound for a valid {@code server_time} Unix seconds value (2100-01-01T00:00:00Z). */
    public static final long MAX_SERVER_TIME_SECONDS = 4_102_444_800L;

    private final String baseUrl;
    private final Duration timeout;
    private final int maxResponseBytes;
    private final Clock clock;
    private final HttpClient httpClient;

    /**
     * Parsed result of an unsigned {@code GET /v1/time} synchronization call.
     *
     * @param serverTimeSeconds validated Unix timestamp returned by Paymos ({@code server_time})
     * @param localTimeSeconds local UTC clock epoch seconds recorded upon response completion
     * @param skewSeconds {@code serverTimeSeconds - localTimeSeconds}
     */
    public record ServerTimeResult(long serverTimeSeconds, long localTimeSeconds, long skewSeconds) {
    }

    /**
     * Exception thrown when {@code GET /v1/time} fails transport, HTTP status, size cap, or payload
     * bounds validation. Never leaks raw upstream bodies or low-level exception messages.
     */
    public static final class ServerTimeException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        /** HTTP status code returned by the upstream endpoint, or {@code 0} for transport errors. */
        private final int statusCode;
        private final transient PaymosProblemDetails problemDetails;

        /**
         * Creates a safe {@link ServerTimeException}.
         *
         * @param message fixed safe error description
         * @param statusCode HTTP status code, or {@code 0} for transport/protocol failures
         * @param problemDetails optional sanitized RFC 9457 Problem Details
         */
        public ServerTimeException(String message, int statusCode, PaymosProblemDetails problemDetails) {
            super(Objects.requireNonNull(message, "message"));
            this.statusCode = statusCode;
            this.problemDetails = problemDetails;
        }

        /**
         * Returns the HTTP status code returned by the server, or {@code 0} for transport errors.
         *
         * @return HTTP status code or {@code 0}
         */
        public int statusCode() {
            return statusCode;
        }

        /**
         * Returns sanitized RFC 9457 Problem Details when an HTTP error status was received, or {@code null}.
         *
         * @return parsed/fallback Problem Details or {@code null}
         */
        public PaymosProblemDetails problemDetails() {
            return problemDetails;
        }
    }

    private static final class SharedHttpClientHolder {
        private static final AtomicInteger THREAD_COUNTER = new AtomicInteger(1);
        static final HttpClient INSTANCE = createHardenedClient(DEFAULT_TIMEOUT);

        private static HttpClient createHardenedClient(Duration connectTimeout) {
            ClassLoader previousCl = Thread.currentThread().getContextClassLoader();
            ClassLoader systemCl = ClassLoader.getSystemClassLoader();
            ThreadPoolExecutor daemonExecutor = new ThreadPoolExecutor(
                    4,
                    16,
                    60L,
                    TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(64),
                    runnable -> {
                        Thread t = new Thread(runnable, "paymos-vaadin-http-" + THREAD_COUNTER.getAndIncrement());
                        t.setDaemon(true);
                        t.setContextClassLoader(systemCl);
                        return t;
                    },
                    new ThreadPoolExecutor.AbortPolicy()
            );
            daemonExecutor.allowCoreThreadTimeOut(true);
            SSLParameters sslParameters = new SSLParameters();
            sslParameters.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
            sslParameters.setEndpointIdentificationAlgorithm("HTTPS");
            try {
                Thread.currentThread().setContextClassLoader(systemCl);
                return HttpClient.newBuilder()
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .connectTimeout(connectTimeout)
                        .sslParameters(sslParameters)
                        .executor(daemonExecutor)
                        .build();
            } finally {
                Thread.currentThread().setContextClassLoader(previousCl);
            }
        }
    }

    /**
     * Creates a production-hardened client strictly targeting {@code https://api.paymos.io/v1/time}.
     */
    public PaymosServerTimeClient() {
        this(DEFAULT_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES);
    }

    /**
     * Creates a production-hardened client strictly targeting {@code https://api.paymos.io/v1/time}
     * with custom timeout and response size limits.
     *
     * @param timeout request timeout in {@code (0, 60s]}
     * @param maxResponseBytes response byte cap in {@code [64, 1 MiB]}
     * @throws IllegalArgumentException if {@code timeout} or {@code maxResponseBytes} is out of bounds
     */
    public PaymosServerTimeClient(Duration timeout, int maxResponseBytes) {
        this(
                PaymosCatalog.API_BASE_URL,
                false,
                timeout,
                maxResponseBytes,
                Clock.systemUTC(),
                SharedHttpClientHolder.INSTANCE
        );
    }

    /**
     * Package-private constructor allowing loopback HTTP testing with a local mock server while
     * keeping all public constructors strictly locked to {@code https://api.paymos.io}.
     */
    PaymosServerTimeClient(
            String baseUrl,
            boolean allowLoopbackHttp,
            Duration timeout,
            int maxResponseBytes,
            Clock clock,
            HttpClient httpClient
    ) {
        this.baseUrl = PaymosCheckoutUrl.validateApiBaseUrl(baseUrl, allowLoopbackHttp);
        if (timeout == null || timeout.isZero() || timeout.isNegative() || timeout.compareTo(MAX_TIMEOUT) > 0) {
            throw new IllegalArgumentException(
                    "timeout must be positive and at most " + MAX_TIMEOUT.toSeconds() + " seconds.");
        }
        if (maxResponseBytes < MIN_MAX_RESPONSE_BYTES || maxResponseBytes > MAX_CONFIGURABLE_RESPONSE_BYTES) {
            throw new IllegalArgumentException(
                    "maxResponseBytes must be between " + MIN_MAX_RESPONSE_BYTES
                            + " and " + MAX_CONFIGURABLE_RESPONSE_BYTES + ".");
        }
        this.timeout = timeout;
        this.maxResponseBytes = maxResponseBytes;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
    }

    /**
     * Returns the locked base origin URL for this client.
     *
     * @return API origin URL ({@code https://api.paymos.io} in production)
     */
    public String baseUrl() {
        return baseUrl;
    }

    /**
     * Calls unsigned {@code GET /v1/time} (sending zero {@code Authorization} or
     * {@code X-Request-Timestamp} headers) and strictly validates {@code {"server_time": <int64>}}.
     *
     * @return validated {@link ServerTimeResult}
     * @throws ServerTimeException if the HTTP call, status, size bound, JSON syntax, or timestamp bounds fail
     */
    public ServerTimeResult fetchServerTime() {
        URI targetUri = URI.create(baseUrl + TIME_PATH);
        HttpRequest request = HttpRequest.newBuilder(targetUri)
                .timeout(timeout)
                .GET()
                .header("Accept", "application/json")
                .header("User-Agent", PaymosCatalog.USER_AGENT)
                .build();

        HttpResponse<String> response;
        try {
            HttpResponse.BodyHandler<String> bodyHandler = responseInfo -> {
                try {
                    OptionalLong contentLength = responseInfo.headers().firstValueAsLong("Content-Length");
                    if (contentLength.isPresent() && contentLength.getAsLong() > maxResponseBytes) {
                        return new RejectingTooLargeBodySubscriber();
                    }
                } catch (NumberFormatException ignored) {
                    // Malformed Content-Length header; enforce byte cap while streaming chunks.
                }
                return new BoundedUtf8BodySubscriber(maxResponseBytes);
            };
            CompletableFuture<HttpResponse<String>> future = httpClient.sendAsync(request, bodyHandler);
            try {
                response = future.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
            } catch (TimeoutException timeoutEx) {
                future.cancel(true);
                throw new ServerTimeException("Paymos /v1/time request timed out.", 0, null);
            } catch (InterruptedException interrupted) {
                future.cancel(true);
                Thread.currentThread().interrupt();
                throw new ServerTimeException("Paymos /v1/time request was interrupted.", 0, null);
            } catch (ExecutionException execEx) {
                throw classifyTransportFailure(execEx);
            }
        } catch (ServerTimeException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new ServerTimeException("Paymos /v1/time request failed.", 0, null);
        }

        int status = response.statusCode();
        String body = response.body() == null ? "" : response.body();

        if (status >= 300 && status <= 399) {
            throw new ServerTimeException(
                    "Paymos /v1/time rejected HTTP redirect (" + status + ").",
                    status,
                    PaymosProblemDetails.localError(
                            502,
                            "bad_gateway",
                            "Unexpected Redirect",
                            "Paymos /v1/time rejected an unexpected HTTP redirect."
                    )
            );
        }
        if (status != 200) {
            PaymosProblemDetails problem = PaymosProblemDetails.parseOrFallback(status, body);
            throw new ServerTimeException(problem.toSafeSummary(), status, problem);
        }

        return parseServerTimeBody(body, clock.instant().getEpochSecond());
    }

    /**
     * Strictly parses and validates a {@code GET /v1/time} JSON body ({@code {"server_time": <int64>}}).
     *
     * @param body exact UTF-8 JSON response body
     * @param localTimeSeconds current local UTC epoch seconds
     * @return validated {@link ServerTimeResult}
     * @throws ServerTimeException if JSON is invalid, {@code server_time} is missing/non-integer, or out of bounds
     */
    public static ServerTimeResult parseServerTimeBody(String body, long localTimeSeconds) {
        if (body == null || body.isBlank()) {
            throw new ServerTimeException("Paymos /v1/time returned an empty response body.", 200, null);
        }
        final Map<String, Object> obj;
        try {
            obj = PaymosJson.parseObject(body);
        } catch (PaymosJson.JsonException ex) {
            throw new ServerTimeException("Paymos /v1/time returned invalid JSON.", 200, null);
        }
        Long serverTime = PaymosJson.getLong(obj, "server_time");
        if (serverTime == null) {
            throw new ServerTimeException(
                    "Paymos /v1/time response is missing integer field server_time.", 200, null);
        }
        if (serverTime < MIN_SERVER_TIME_SECONDS || serverTime > MAX_SERVER_TIME_SECONDS) {
            throw new ServerTimeException(
                    "Paymos /v1/time returned an out-of-bounds server_time value.", 200, null);
        }
        long skew;
        try {
            skew = Math.subtractExact(serverTime, localTimeSeconds);
        } catch (ArithmeticException ex) {
            throw new ServerTimeException("Local clock epoch timestamp is out of bounds.", 200, null);
        }
        return new ServerTimeResult(serverTime, localTimeSeconds, skew);
    }

    private static final class PayloadTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        PayloadTooLargeException() {
            super("Response exceeded maximum size limit.");
        }
    }

    private static final class InvalidUtf8Exception extends IOException {
        private static final long serialVersionUID = 1L;

        InvalidUtf8Exception() {
            super("Response is not valid UTF-8.");
        }
    }

    private static ServerTimeException classifyTransportFailure(Throwable root) {
        Throwable cur = root;
        for (int depth = 0; cur != null && depth < 16; depth++, cur = cur.getCause()) {
            if (cur instanceof PayloadTooLargeException) {
                return new ServerTimeException(
                        "Paymos /v1/time response exceeded maximum allowed size.", 0, null);
            }
            if (cur instanceof InvalidUtf8Exception) {
                return new ServerTimeException(
                        "Paymos /v1/time response was not valid UTF-8.", 0, null);
            }
            if (cur instanceof HttpTimeoutException || cur instanceof TimeoutException) {
                return new ServerTimeException("Paymos /v1/time request timed out.", 0, null);
            }
            if (cur instanceof SSLException) {
                return new ServerTimeException("Paymos /v1/time TLS handshake failed.", 0, null);
            }
            if (cur instanceof ConnectException) {
                return new ServerTimeException("Unable to connect to Paymos API.", 0, null);
            }
        }
        return new ServerTimeException("Paymos /v1/time transport request failed.", 0, null);
    }

    private static final class RejectingTooLargeBodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final CompletableFuture<String> result = new CompletableFuture<>();

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            subscription.cancel();
            result.completeExceptionally(new PayloadTooLargeException());
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            // Cancelled on subscribe.
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(new PayloadTooLargeException());
        }

        @Override
        public void onComplete() {
            result.completeExceptionally(new PayloadTooLargeException());
        }
    }

    private static final class BoundedUtf8BodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private int totalBytes;

        BoundedUtf8BodySubscriber(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(1);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer buf : items) {
                int remaining = buf.remaining();
                if (remaining == 0) {
                    continue;
                }
                if (totalBytes > maxBytes - remaining) {
                    if (subscription != null) {
                        subscription.cancel();
                    }
                    result.completeExceptionally(new PayloadTooLargeException());
                    return;
                }
                byte[] chunk = new byte[remaining];
                buf.get(chunk);
                buffer.write(chunk, 0, remaining);
                totalBytes += remaining;
            }
            if (!result.isDone() && subscription != null) {
                subscription.request(1);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            if (result.isDone()) {
                return;
            }
            try {
                String text = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(buffer.toByteArray()))
                        .toString();
                result.complete(text);
            } catch (CharacterCodingException ex) {
                result.completeExceptionally(new InvalidUtf8Exception());
            }
        }
    }
}
