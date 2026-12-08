package com.aegismesh.backend.incident.dto;

import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;

public record AgentTraceRequest(
        @Size(max = 50) List<Map<String, Object>> agentTrace
) {
}
