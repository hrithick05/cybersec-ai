package com.aegismesh.backend.action.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

public record SimulatedBlockRequest(
        @NotNull @Positive Long actionId
) {
}
