package com.aegismesh.backend.incident;

import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class BulkIncidentRetryService {

    static final int MAX_BATCH_SIZE = 5;
    private static final int MAX_PENDING_LOOKUP = 200;
    private static final Logger log =
            LoggerFactory.getLogger(BulkIncidentRetryService.class);

    private final IncidentService incidentService;
    private final IncidentCreatedKafkaPublisher publisher;
    private final BulkRetryRateLimiter rateLimiter;

    public BulkIncidentRetryService(
            IncidentService incidentService,
            IncidentCreatedKafkaPublisher publisher,
            BulkRetryRateLimiter rateLimiter
    ) {
        this.incidentService = incidentService;
        this.publisher = publisher;
        this.rateLimiter = rateLimiter;
    }

    public RetryBatch queuePending(int requestedLimit) {
        if (requestedLimit < 1 || requestedLimit > MAX_BATCH_SIZE) {
            throw new IllegalArgumentException(
                    "limit must be between 1 and " + MAX_BATCH_SIZE);
        }
        List<Incident> pending =
                incidentService.findRetryablePending(MAX_PENDING_LOOKUP);
        if (pending.isEmpty()) {
            return new RetryBatch(List.of());
        }
        List<Incident> eligible = new ArrayList<>();
        long minimumCooldown = Long.MAX_VALUE;
        for (Incident incident : pending) {
            long cooldown = rateLimiter.providerCooldownRemainingSeconds(
                    incident.getAnalysisError(), incident.getUpdatedAt());
            if (cooldown > 0) {
                minimumCooldown = Math.min(minimumCooldown, cooldown);
            } else {
                eligible.add(incident);
            }
        }
        if (eligible.isEmpty() && minimumCooldown != Long.MAX_VALUE) {
            throw new BulkRetryRateLimiter.BulkRetryRateLimitException(
                    "Provider rate-limit cooldown is active; retry after "
                            + minimumCooldown + " seconds",
                    minimumCooldown);
        }
        List<Incident> batch = eligible.stream().limit(requestedLimit).toList();
        if (batch.isEmpty()) {
            return new RetryBatch(List.of());
        }
        rateLimiter.reserve(batch.size());
        List<String> queued = new ArrayList<>();
        for (Incident incident : batch) {
            try {
                publisher.publishForRetry(incident);
                queued.add(incident.publicId());
            } catch (RuntimeException ex) {
                log.error("Bulk retry publishing stopped after {} incidents", queued.size(), ex);
                throw new BulkRetryPublicationException(queued, ex);
            }
        }
        return new RetryBatch(queued);
    }

    public record RetryBatch(List<String> incidents, int queued) {
        public RetryBatch(List<String> incidents) {
            this(incidents, incidents.size());
        }

        public RetryBatch {
            incidents = List.copyOf(incidents);
            queued = incidents.size();
        }
    }

    public static class BulkRetryPublicationException extends RuntimeException {
        private final List<String> queued;

        public BulkRetryPublicationException(List<String> queued, Throwable cause) {
            super("Some bulk retry events may already be queued", cause);
            this.queued = List.copyOf(queued);
        }

        public List<String> queued() {
            return queued;
        }
    }
}
