package com.aegismesh.backend.alert.dto;

import java.time.Instant;
import java.util.List;

public record IpHistoryResponse(
        String srcIp,
        long rollingCount,
        Instant lastSeen,
        List<String> alertIds
) {
}
