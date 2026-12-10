package com.aegismesh.backend.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.when;

import com.aegismesh.backend.alert.dto.ApiError;
import com.aegismesh.backend.incident.InvestigationDispatcher;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.ResourceAccessException;

@ExtendWith(MockitoExtension.class)
class AiStatusControllerTest {

    @Mock
    private InvestigationDispatcher dispatcher;

    @InjectMocks
    private AiStatusController controller;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void returnsAiServiceDiagnostics() throws Exception {
        JsonNode models = objectMapper.readTree("{\"model_version\":\"v1\"}");
        when(dispatcher.models()).thenReturn(models);

        var response = controller.models();

        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertSame(models, response.getBody());
    }

    @Test
    void reportsUnavailableAiServiceWithoutReturningSuccessShape() {
        when(dispatcher.agentStatus()).thenThrow(
                new ResourceAccessException("AI service offline"));

        var response = controller.status();

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, response.getStatusCode());
        ApiError error = assertInstanceOf(ApiError.class, response.getBody());
        assertEquals("AI service diagnostics are unavailable", error.message());
        assertEquals("/api/ai/status", error.path());
    }
}
