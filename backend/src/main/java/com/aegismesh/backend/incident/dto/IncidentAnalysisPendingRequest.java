package com.aegismesh.backend.incident.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record IncidentAnalysisPendingRequest(
        @NotNull Boolean analysisPending,
        @Size(max = 512) String analysisError
) {
}
