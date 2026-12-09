package com.aegismesh.backend.action.dto;

import com.aegismesh.backend.action.AuditLog;
import java.time.Instant;

public record AuditLogResponse(
        Long id,
        Long actionId,
        String proposalId,
        Long incidentId,
        String eventType,
        String actionType,
        String target,
        String decision,
        String actor,
        String comment,
        Instant createdAt,
        String adapterMode,
        String beforeState,
        String afterState,
        String rollbackPayload,
        String rollbackPath,
        Instant expiresAt
) {
    public static AuditLogResponse from(AuditLog log) {
        return new AuditLogResponse(
                log.getId(),
                log.getActionId(),
                log.getProposalId(),
                log.getIncidentId(),
                log.getEventType(),
                log.getActionType(),
                log.getTarget(),
                log.getDecision(),
                log.getActor(),
                log.getComment(),
                log.getCreatedAt(),
                log.getAdapterMode(),
                log.getBeforeState(),
                log.getAfterState(),
                log.getRollbackPayload(),
                log.getRollbackPath(),
                log.getExpiresAt()
        );
    }
}
