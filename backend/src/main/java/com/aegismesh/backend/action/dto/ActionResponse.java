package com.aegismesh.backend.action.dto;

import com.aegismesh.backend.action.Action;
import com.aegismesh.backend.action.ActionStatus;
import com.aegismesh.backend.action.ActionType;
import java.time.Instant;
import java.util.List;

public record ActionResponse(
        Long id,
        String actionId,
        String proposalId,
        Long incidentId,
        String incidentPublicId,
        String incidentTitle,
        String incidentSummary,
        List<String> evidence,
        String mitreTechnique,
        String tactic,
        ActionType actionType,
        String target,
        String tier,
        String blastRadius,
        String reason,
        String risk,
        List<String> alternatives,
        String criticVerdict,
        ActionStatus status,
        String decisionComment,
        String decidedBy,
        Instant decidedAt,
        Instant createdAt,
        String adapterMode,
        String beforeState,
        String afterState,
        String rollbackPayload,
        String rollbackPath,
        Instant expiresAt,
        String executionStatus
) {
    public static ActionResponse from(Action action) {
        var incident = action.getIncident();
        return new ActionResponse(
                action.getId(),
                action.publicId(),
                action.getProposalId(),
                incident != null ? incident.getId() : null,
                incident != null ? incident.publicId() : null,
                incident != null ? incident.getTitle() : null,
                incident != null ? incident.getSummary() : null,
                incident != null ? incident.getAnalysisEvidence() : List.of(),
                incident != null ? incident.getMitreTechnique() : null,
                incident != null ? incident.getTactic() : null,
                action.getActionType(),
                action.getTarget(),
                action.getTier(),
                action.getBlastRadius(),
                action.getReason(),
                action.getRisk(),
                action.getAlternatives(),
                action.getCriticVerdict(),
                action.getStatus(),
                action.getDecisionComment(),
                action.getDecidedBy(),
                action.getDecidedAt(),
                action.getCreatedAt(),
                action.getAdapterMode(),
                action.getBeforeState(),
                action.getAfterState(),
                action.getRollbackPayload(),
                action.getRollbackPath(),
                action.getExpiresAt(),
                action.getExecutionStatus()
        );
    }
}
