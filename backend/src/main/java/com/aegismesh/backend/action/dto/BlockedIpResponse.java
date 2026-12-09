package com.aegismesh.backend.action.dto;

import com.aegismesh.backend.action.BlockedIp;
import java.time.Instant;

public record BlockedIpResponse(
        Long id,
        Long actionId,
        String actionPublicId,
        Long incidentId,
        String incidentPublicId,
        String target,
        String mode,
        Instant createdAt,
        String adapterMode,
        String beforeState,
        String afterState,
        String rollbackPayload,
        Instant expiresAt
) {
    public static BlockedIpResponse from(BlockedIp blockedIp) {
        var action = blockedIp.getAction();
        var incident = action.getIncident();
        return new BlockedIpResponse(
                blockedIp.getId(),
                action.getId(),
                action.publicId(),
                incident == null ? null : incident.getId(),
                incident == null ? null : incident.publicId(),
                blockedIp.getTarget(),
                blockedIp.getMode(),
                blockedIp.getCreatedAt(),
                blockedIp.getAdapterMode(),
                blockedIp.getBeforeState(),
                blockedIp.getAfterState(),
                blockedIp.getRollbackPayload(),
                blockedIp.getExpiresAt()
        );
    }
}
