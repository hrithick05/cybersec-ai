package com.aegismesh.backend.alert.dto;

import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.AlertStatus;
import com.aegismesh.backend.alert.Severity;
import java.time.Instant;

public record AlertResponse(
        Long id,
        String alertId,
        String eventId,
        Instant timestamp,
        String srcIp,
        String dstIp,
        String attackType,
        double confidence,
        String modelVersion,
        int occurrenceCount,
        Instant lastSeen,
        Severity severity,
        AlertStatus status,
        Instant createdAt
) {
    public static AlertResponse from(Alert alert) {
        return new AlertResponse(
                alert.getId(),
                alert.getAlertId(),
                alert.getEventId(),
                alert.getAlertTimestamp(),
                alert.getSrcIp(),
                alert.getDstIp(),
                alert.getAttackType(),
                alert.getConfidence(),
                alert.getModelVersion(),
                alert.getOccurrenceCount(),
                alert.getLastSeen(),
                alert.getSeverity(),
                alert.getStatus(),
                alert.getCreatedAt()
        );
    }
}
