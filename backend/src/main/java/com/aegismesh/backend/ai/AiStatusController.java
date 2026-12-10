package com.aegismesh.backend.ai;

import com.aegismesh.backend.alert.dto.ApiError;
import com.aegismesh.backend.incident.InvestigationDispatcher;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.function.Supplier;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClientException;

@RestController
@RequestMapping("/api/ai")
public class AiStatusController {

    private final InvestigationDispatcher dispatcher;

    public AiStatusController(InvestigationDispatcher dispatcher) {
        this.dispatcher = dispatcher;
    }

    @GetMapping("/status")
    public ResponseEntity<?> status() {
        return forward(dispatcher::agentStatus, "/api/ai/status");
    }

    @GetMapping("/models")
    public ResponseEntity<?> models() {
        return forward(dispatcher::models, "/api/ai/models");
    }

    @GetMapping("/coverage")
    public ResponseEntity<?> coverage() {
        return forward(
                () -> dispatcher.coverage(
                        com.aegismesh.backend.tenant.TenantContext.get()),
                "/api/ai/coverage");
    }

    private static ResponseEntity<?> forward(
            Supplier<JsonNode> request,
            String path
    ) {
        try {
            return ResponseEntity.ok(request.get());
        } catch (RestClientException ex) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(ApiError.of(
                            503,
                            "Service Unavailable",
                            "AI service diagnostics are unavailable",
                            path));
        }
    }
}
