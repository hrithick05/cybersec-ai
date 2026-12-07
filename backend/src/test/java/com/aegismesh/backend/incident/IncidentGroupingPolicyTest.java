package com.aegismesh.backend.incident;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class IncidentGroupingPolicyTest {

    private static final Duration WINDOW = Duration.ofMinutes(5);
    private static final Instant LAST_SEEN = Instant.parse("2026-12-06T12:00:00Z");

    @Test
    void attachesAtExactWindowBoundaryAndJustInside() {
        assertThat(shouldAttach(LAST_SEEN.plus(WINDOW))).isTrue();
        assertThat(shouldAttach(LAST_SEEN.plus(WINDOW).minusNanos(1))).isTrue();
    }

    @Test
    void doesNotAttachJustOutsideWindow() {
        assertThat(shouldAttach(LAST_SEEN.plus(WINDOW).plusNanos(1))).isFalse();
    }

    @Test
    void handlesOutOfOrderAlertsAtTheBoundary() {
        assertThat(shouldAttach(LAST_SEEN.minus(WINDOW))).isTrue();
        assertThat(shouldAttach(LAST_SEEN.minus(WINDOW).minusNanos(1))).isFalse();
    }

    @Test
    void onlyOpenIncidentsFromTheSameSourceCanBeGrouped() {
        assertThat(IncidentGroupingPolicy.shouldAttach(
                IncidentStatus.CLOSED, "192.0.2.10", LAST_SEEN,
                "192.0.2.10", LAST_SEEN, WINDOW)).isFalse();
        assertThat(IncidentGroupingPolicy.shouldAttach(
                IncidentStatus.OPEN, "192.0.2.10", LAST_SEEN,
                "192.0.2.11", LAST_SEEN, WINDOW)).isFalse();
    }

    private static boolean shouldAttach(Instant alertTimestamp) {
        return IncidentGroupingPolicy.shouldAttach(
                IncidentStatus.OPEN, "192.0.2.10", LAST_SEEN,
                "192.0.2.10", alertTimestamp, WINDOW);
    }
}
