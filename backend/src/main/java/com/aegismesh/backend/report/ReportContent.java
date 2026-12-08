package com.aegismesh.backend.report;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;

public record ReportContent(
        @NotBlank @Size(max = 2_000) String executiveSummary,
        @NotNull @Size(max = 1_000) List<@Valid ReportTimelineEvent> timeline,
        @NotNull @Size(max = 500) List<@NotBlank @Size(max = 300) String> affectedAssets,
        @NotBlank @Size(max = 2_000) String attackDescription,
        @NotNull @Valid ReportMitreMapping mitreMapping,
        @NotNull @Size(max = 100) List<@NotBlank @Size(max = 1_000) String> actionsTaken,
        @NotNull @Size(max = 100) List<@Valid ReportRecommendation> recommendations,
        @NotNull @Size(max = 100) List<@NotBlank @Size(max = 1_000) String> lessonsLearned,
        @NotNull @Size(max = 100) List<@NotBlank @Size(max = 500) String> dataGaps,
        @Size(max = 4_000) String threatIntelligence,
        @Size(max = 4_000) String riskAssessment
) {
}
