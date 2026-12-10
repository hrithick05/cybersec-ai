package com.aegismesh.backend;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestTemplate;

/**
 * Regression test for the live-only backend→AI bug: the default JDK
 * HttpClient-based request factory attempted an h2c upgrade and sent a
 * chunked body that uvicorn dropped, so FastAPI saw an empty payload.
 * The {@link AegisMeshApplication#simpleClientHttpCustomizer()} forces
 * {@code SimpleClientHttpRequestFactory}, which speaks plain HTTP/1.1 with
 * Content-Length. This test proves the customized RestTemplate works against
 * a stub server that rejects chunked transfer-encoding and h2c upgrades.
 */
class AiServiceRestTemplateTest {

    @Test
    void customizedRestTemplateSpeaksHttp11ToStrictServer() throws Exception {
        AtomicReference<String> transferEncoding = new AtomicReference<>();
        AtomicReference<String> upgrade = new AtomicReference<>();
        AtomicReference<String> connection = new AtomicReference<>();
        AtomicReference<String> http2Settings = new AtomicReference<>();
        AtomicReference<String> receivedBody = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/resume", exchange -> {
            Map<String, List<String>> headers = exchange.getRequestHeaders();
            transferEncoding.set(first(headers, "Transfer-Encoding"));
            upgrade.set(first(headers, "Upgrade"));
            connection.set(first(headers, "Connection"));
            http2Settings.set(first(headers, "HTTP2-Settings"));
            receivedBody.set(new String(
                    exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            boolean rejected = isChunked(transferEncoding.get())
                    || isH2cUpgrade(upgrade.get(), connection.get(), http2Settings.get());
            if (rejected) {
                exchange.sendResponseHeaders(501, -1);
            } else {
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                byte[] ok = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, ok.length);
                exchange.getResponseBody().write(ok);
            }
            exchange.close();
        });
        server.start();
        try {
            RestTemplate restTemplate = new RestTemplateBuilder().build();
            new AegisMeshApplication().simpleClientHttpCustomizer().customize(restTemplate);

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);
            headers.set("X-Service-Token", "test-investigation-token-0123456789");
            HttpEntity<String> entity = new HttpEntity<>(
                    "{\"incident_id\":42,\"decision\":\"APPROVED\"}", headers);

            ResponseEntity<String> response = restTemplate.exchange(
                    "http://127.0.0.1:" + server.getAddress().getPort() + "/resume",
                    HttpMethod.POST,
                    entity,
                    String.class);

            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
            assertThat(response.getBody()).isEqualTo("{\"ok\":true}");
            assertThat(receivedBody.get()).contains("\"incident_id\":42");
            assertThat(isChunked(transferEncoding.get())).isFalse();
            assertThat(isH2cUpgrade(upgrade.get(), connection.get(), http2Settings.get()))
                    .isFalse();
        } finally {
            server.stop(0);
        }
    }

    private static String first(Map<String, List<String>> headers, String name) {
        List<String> values = headers.get(name);
        return values == null || values.isEmpty() ? null : values.get(0);
    }

    private static boolean isChunked(String transferEncoding) {
        return transferEncoding != null
                && transferEncoding.toLowerCase().contains("chunked");
    }

    private static boolean isH2cUpgrade(String upgrade, String connection, String http2Settings) {
        boolean upgradeH2c = upgrade != null && upgrade.toLowerCase().contains("h2c");
        boolean connectionUpgrade = connection != null
                && connection.toLowerCase().contains("upgrade");
        return upgradeH2c || (connectionUpgrade && http2Settings != null);
    }
}
