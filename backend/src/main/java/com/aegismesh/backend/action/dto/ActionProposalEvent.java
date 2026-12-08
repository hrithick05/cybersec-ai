package com.aegismesh.backend.action.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.util.List;

public record ActionProposalEvent(
        @NotBlank @Size(max = 64) String proposalId,
        @NotNull @Positive Long incidentId,
        @NotBlank String actionType,
        @NotBlank @Size(max = 45) String target,
        @NotBlank @Size(max = 1000) String reasoning,
        @NotBlank @Size(max = 500) String risk,
        @NotNull @Size(max = 5) List<@NotBlank @Size(max = 300) String> alternatives,
        @Size(max = 255) String incidentTitle,
        @Size(max = 2000) String incidentSummary,
        @Size(max = 16) String severity,
        @NotNull @Size(max = 20) List<@NotBlank @Size(max = 500) String> evidence,
        @Size(max = 32) String mitreTechnique,
        @Size(max = 64) String tactic,
        @Size(max = 64) String tenantId
) {
    /** Backward-compatible constructor; defaults to the seeded tenant. */
    public ActionProposalEvent(
            String proposalId, Long incidentId, String actionType, String target,
            String reasoning, String risk, List<String> alternatives,
            String incidentTitle, String incidentSummary, String severity,
            List<String> evidence, String mitreTechnique, String tactic
    ) {
        this(proposalId, incidentId, actionType, target, reasoning, risk,
                alternatives, incidentTitle, incidentSummary, severity, evidence,
                mitreTechnique, tactic,
                com.aegismesh.backend.tenant.TenantContext.DEFAULT_TENANT);
    }
}
