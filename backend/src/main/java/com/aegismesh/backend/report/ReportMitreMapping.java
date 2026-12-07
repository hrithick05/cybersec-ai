package com.aegismesh.backend.report;

import jakarta.validation.constraints.Size;

public record ReportMitreMapping(
        @Size(max = 32) String techniqueId,
        @Size(max = 128) String tactic,
        @Size(max = 500) String rationale
) {
}
