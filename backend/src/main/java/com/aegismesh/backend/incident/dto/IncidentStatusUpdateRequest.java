package com.aegismesh.backend.incident.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record IncidentStatusUpdateRequest(
        @NotBlank @Pattern(regexp = "^(OPEN|INVESTIGATING|PENDING_APPROVAL|ACTIONED|CLOSED)$")
        String status
) {
}
