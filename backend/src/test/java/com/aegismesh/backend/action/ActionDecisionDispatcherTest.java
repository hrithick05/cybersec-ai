package com.aegismesh.backend.action;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.aegismesh.backend.incident.Incident;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.kafka.core.KafkaTemplate;

class ActionDecisionDispatcherTest {

    @Test
    void dispatchSendsResumeAsJsonBody() throws Exception {
        AtomicReference<String> receivedContentType = new AtomicReference<>();
        AtomicReference<String> receivedBody = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/resume", exchange -> {
            receivedContentType.set(exchange.getRequestHeaders().getFirst("Content-Type"));
            receivedBody.set(new String(
                    exchange.getRequestBody().readAllBytes(),
                    StandardCharsets.UTF_8
            ));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            @SuppressWarnings("unchecked")
            KafkaTemplate<String, String> kafkaTemplate = mock(KafkaTemplate.class);
            when(kafkaTemplate.send(
                    org.mockito.ArgumentMatchers.anyString(),
                    org.mockito.ArgumentMatchers.anyString(),
                    org.mockito.ArgumentMatchers.anyString()
            )).thenReturn(CompletableFuture.completedFuture(null));

            ObjectMapper objectMapper = new ObjectMapper().findAndRegisterModules();
            ActionDecisionDispatcher dispatcher = new ActionDecisionDispatcher(
                    kafkaTemplate,
                    objectMapper,
                    new RestTemplateBuilder(),
                    "actions.decided",
                    "http://127.0.0.1:" + server.getAddress().getPort(),
                    "test-investigation-token-0123456789"
            );
            Action action = mock(Action.class);
            Incident incident = mock(Incident.class);
            when(action.getProposalId()).thenReturn("proposal-444");
            when(action.getIncident()).thenReturn(incident);
            when(incident.getId()).thenReturn(444L);
            when(action.getId()).thenReturn(193L);
            when(action.getActionType()).thenReturn(ActionType.BLOCK_IP);
            when(action.getTarget()).thenReturn("8.8.8.8");
            when(action.getStatus()).thenReturn(ActionStatus.APPROVED);
            when(action.getDecisionComment()).thenReturn("Approved for dry-run.");
            when(action.getDecidedBy()).thenReturn("admin");
            when(action.getDecidedAt()).thenReturn(Instant.parse("2026-12-10T04:14:32.385710Z"));
            when(action.getTenantId()).thenReturn("default");

            dispatcher.dispatch(action);

            assertThat(receivedContentType.get()).startsWith("application/json");
            JsonNode body = objectMapper.readTree(receivedBody.get());
            assertThat(body.get("incident_id").asLong()).isEqualTo(444);
            assertThat(body.get("proposal_id").asText()).isEqualTo("proposal-444");
            assertThat(body.get("action_id").asLong()).isEqualTo(193);
            assertThat(body.get("decision").asText()).isEqualTo("APPROVED");
            assertThat(body.get("comment").asText()).isEqualTo("Approved for dry-run.");
        } finally {
            server.stop(0);
        }
    }
}
