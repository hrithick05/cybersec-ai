package com.aegismesh.backend.report;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record ReportRecommendation(
        @NotNull @Pattern(regexp = "^(HIGH|MEDIUM|LOW)$") String priority,
        @NotBlank @Size(max = 500) String recommendation,
        @NotBlank @Size(max = 500) String rationale
) {
}
