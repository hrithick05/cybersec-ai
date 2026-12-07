package com.aegismesh.backend.report;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;

public record ReportTimelineEvent(
        @NotNull Instant timestamp,
        @NotBlank @Size(max = 500) String event
) {
}
