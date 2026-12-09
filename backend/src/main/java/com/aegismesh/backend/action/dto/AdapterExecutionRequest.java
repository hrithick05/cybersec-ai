package com.aegismesh.backend.action.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

public record AdapterExecutionRequest(
        @NotNull @Positive Long actionId,
        @NotBlank String beforeState,
        @NotBlank String afterState,
        @NotBlank String rollbackPayload,
        @NotBlank String rollbackPath
) {
}
