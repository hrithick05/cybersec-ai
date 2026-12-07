package com.aegismesh.backend.incident.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;

public record CreateIncidentRequest(
        @NotBlank @Size(max = 255) String title,
        String summary,
        String severity,
        List<Long> alertIds
) {
}
