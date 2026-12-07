package com.aegismesh.backend.report;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

public record ReportRequest(
        @NotNull @Positive Long incidentId,
        @NotNull @Valid ReportContent report
) {
}
