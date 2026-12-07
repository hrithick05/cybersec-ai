package com.aegismesh.backend.incident.dto;

import jakarta.validation.constraints.NotNull;

public record IncidentAnalysisPendingRequest(@NotNull Boolean analysisPending) {
}
