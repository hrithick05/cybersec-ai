package com.aegismesh.backend.action.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record CreateActionRequest(
        Long incidentId,
        @NotBlank String actionType,
        @NotBlank @Size(max = 255) String target,
        String tier,
        String blastRadius,
        String reason,
        String criticVerdict
) {
}
