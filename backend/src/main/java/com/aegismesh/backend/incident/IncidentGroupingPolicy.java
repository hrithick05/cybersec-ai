package com.aegismesh.backend.incident;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

public final class IncidentGroupingPolicy {

    private IncidentGroupingPolicy() {
    }

    public static boolean shouldAttach(
            IncidentStatus status,
            String incidentSrcIp,
            Instant incidentLastSeen,
            String alertSrcIp,
            Instant alertTimestamp,
            Duration window
    ) {
        if (status != IncidentStatus.OPEN
                || !Objects.equals(incidentSrcIp, alertSrcIp)
                || incidentLastSeen == null
                || alertTimestamp == null
                || window.isNegative()) {
            return false;
        }
        return Duration.between(incidentLastSeen, alertTimestamp)
                .abs()
                .compareTo(window) <= 0;
    }
}
