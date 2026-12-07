package com.aegismesh.backend.action.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record DecisionRequest(
        @NotBlank String decision,
        @NotBlank @Size(max = 2000) String comment
) {
}
