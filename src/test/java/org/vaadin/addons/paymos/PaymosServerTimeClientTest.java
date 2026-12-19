package org.vaadin.addons.paymos;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * End-to-end HTTP tests for unsigned {@link PaymosServerTimeClient} against a local loopback server.
 */
final class PaymosServerTimeClientTest {

    private HttpServer server;
    private String loopbackBaseUrl;
    private final HttpClient testHttpClient = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        loopbackBaseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void productionConstructorLocksOriginToApiPaymosIo() {
        PaymosServerTimeClient prod = new PaymosServerTimeClient();
        assertEquals("https://api.paymos.io", prod.baseUrl());
    }

    @Test
    void fetchServerTimeCallsUnsignedGetV1TimeAndComputesSkew() {
        AtomicReference<String> seenMethod = new AtomicReference<>();
        AtomicReference<String> seenAuth = new AtomicReference<>();
        AtomicReference<String> seenTs = new AtomicReference<>();
        AtomicReference<String> seenUa = new AtomicReference<>();

        server.createContext("/v1/time", exchange -> {
            seenMethod.set(exchange.getRequestMethod());
            seenAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            seenTs.set(exchange.getRequestHeaders().getFirst("X-Request-Timestamp"));
            seenUa.set(exchange.getRequestHeaders().getFirst("User-Agent"));
            byte[] body = "{\"server_time\":1700000012}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();

        Clock fixedClock = Clock.fixed(Instant.ofEpochSecond(1700000000L), ZoneOffset.UTC);
        PaymosServerTimeClient client = new PaymosServerTimeClient(
                loopbackBaseUrl, true, Duration.ofSeconds(5), 4096, fixedClock, testHttpClient);

        PaymosServerTimeClient.ServerTimeResult res = client.fetchServerTime();
        assertEquals("GET", seenMethod.get());
        assertNull(seenAuth.get(), "GET /v1/time is anonymous and MUST NOT send Authorization");
        assertNull(seenTs.get(), "GET /v1/time is anonymous and MUST NOT send X-Request-Timestamp");
        assertEquals(PaymosCatalog.USER_AGENT, seenUa.get());
        assertEquals(1700000012L, res.serverTimeSeconds());
        assertEquals(1700000000L, res.localTimeSeconds());
        assertEquals(12L, res.skewSeconds());
    }

    @Test
    void fetchServerTimeRejectsRedirectsWithoutFollowing() {
        server.createContext("/v1/time", exchange -> {
            exchange.getResponseHeaders().set("Location", loopbackBaseUrl + "/v1/redirected");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.start();

        PaymosServerTimeClient client = new PaymosServerTimeClient(
                loopbackBaseUrl, true, Duration.ofSeconds(5), 4096, Clock.systemUTC(), testHttpClient);
        PaymosServerTimeClient.ServerTimeException ex =
                assertThrows(PaymosServerTimeClient.ServerTimeException.class, client::fetchServerTime);
        assertEquals(302, ex.statusCode());
        assertNotNull(ex.problemDetails());
    }

    @Test
    void fetchServerTimeEnforcesResponseSizeCapAndBounds() {
        server.createContext("/v1/time", exchange -> {
            byte[] oversized = ("{\"server_time\":1700000000,\"pad\":\"" + "x".repeat(500) + "\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, oversized.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(oversized);
            }
        });
        server.start();

        PaymosServerTimeClient client = new PaymosServerTimeClient(
                loopbackBaseUrl, true, Duration.ofSeconds(5), 128, Clock.systemUTC(), testHttpClient);
        PaymosServerTimeClient.ServerTimeException ex =
                assertThrows(PaymosServerTimeClient.ServerTimeException.class, client::fetchServerTime);
        assertEquals(0, ex.statusCode());
        assertTrue(ex.getMessage().contains("maximum allowed size"));
    }

    @Test
    void fetchServerTimeRedactsUpstreamErrorsAndRejectsInvalidServerTimeValues() {
        server.createContext("/v1/time", exchange -> {
            byte[] body = "<html>503 internal sk_test_secret88</html>".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(503, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();

        PaymosServerTimeClient client = new PaymosServerTimeClient(
                loopbackBaseUrl, true, Duration.ofSeconds(5), 4096, Clock.systemUTC(), testHttpClient);
        PaymosServerTimeClient.ServerTimeException ex =
                assertThrows(PaymosServerTimeClient.ServerTimeException.class, client::fetchServerTime);
        assertEquals(503, ex.statusCode());
        assertNotNull(ex.problemDetails());
        assertFalse(ex.getMessage().contains("<html>"));
        assertFalse(ex.getMessage().contains("sk_test_secret88"));

        // Direct strict bounds validation checks
        assertThrows(PaymosServerTimeClient.ServerTimeException.class,
                () -> PaymosServerTimeClient.parseServerTimeBody("{\"server_time\":0}", 1700000000L));
        assertThrows(PaymosServerTimeClient.ServerTimeException.class,
                () -> PaymosServerTimeClient.parseServerTimeBody("{\"server_time\":-5}", 1700000000L));
        assertThrows(PaymosServerTimeClient.ServerTimeException.class,
                () -> PaymosServerTimeClient.parseServerTimeBody("{\"server_time\":1700000000000}", 1700000000L));
        assertThrows(PaymosServerTimeClient.ServerTimeException.class,
                () -> PaymosServerTimeClient.parseServerTimeBody("{\"server_time\":1700000000.5}", 1700000000L));
        assertThrows(PaymosServerTimeClient.ServerTimeException.class,
                () -> PaymosServerTimeClient.parseServerTimeBody("{\"server_time\":\"1700000000\"}", 1700000000L));
        assertThrows(PaymosServerTimeClient.ServerTimeException.class,
                () -> PaymosServerTimeClient.parseServerTimeBody("{}", 1700000000L));
    }

    @Test
    void fetchServerTimeEnforcesCapOnChunkedTransferEncoding() {
        server.createContext("/v1/time", exchange -> {
            // Length 0 enables Transfer-Encoding: chunked with no Content-Length header
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                byte[] chunk = "{\"server_time\":1700000000,\"pad\":\"0123456789abcdef\"}".getBytes(StandardCharsets.UTF_8);
                for (int i = 0; i < 6; i++) {
                    os.write(chunk);
                    os.flush();
                }
            } catch (IOException ignored) {
                // Expected when client cancels oversized chunked stream
            }
        });
        server.start();

        PaymosServerTimeClient client = new PaymosServerTimeClient(
                loopbackBaseUrl, true, Duration.ofSeconds(5), 128, Clock.systemUTC(), testHttpClient);
        PaymosServerTimeClient.ServerTimeException ex =
                assertThrows(PaymosServerTimeClient.ServerTimeException.class, client::fetchServerTime);
        assertEquals(0, ex.statusCode());
        assertTrue(ex.getMessage().contains("maximum allowed size"));
    }

    @Test
    void fetchServerTimeAbortsSlowlorisPartialBodyWithinTimeout() {
        server.createContext("/v1/time", exchange -> {
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write("{\"server_t".getBytes(StandardCharsets.UTF_8));
                os.flush();
                Thread.sleep(3000L);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } catch (IOException ignored) {
                // Expected when client times out and cancels
            }
        });
        server.start();

        PaymosServerTimeClient client = new PaymosServerTimeClient(
                loopbackBaseUrl, true, Duration.ofMillis(250), 4096, Clock.systemUTC(), testHttpClient);
        PaymosServerTimeClient.ServerTimeException ex =
                assertThrows(PaymosServerTimeClient.ServerTimeException.class, client::fetchServerTime);
        assertEquals(0, ex.statusCode());
        assertEquals("Paymos /v1/time request timed out.", ex.getMessage());
    }
}
