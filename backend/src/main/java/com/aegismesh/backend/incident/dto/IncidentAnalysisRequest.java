package com.aegismesh.backend.incident.dto;

import com.aegismesh.backend.alert.Severity;
import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;

public record IncidentAnalysisRequest(
        @NotBlank @Size(max = 2000) String analysis,
        @Size(max = 32) String mitreTechnique,
        @Size(max = 64) String tactic,
        @NotNull Severity severity,
        @NotNull @DecimalMin("0.0") @DecimalMax("1.0") Double analysisConfidence,
        @NotBlank @Size(max = 500) String severityJustification,
        @NotNull @Size(max = 20) List<@NotBlank @Size(max = 500) String> evidence,
        @Size(max = 50) List<Map<String, Object>> agentTrace
) {
}
