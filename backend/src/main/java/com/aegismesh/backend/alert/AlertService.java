package com.aegismesh.backend.alert;

import com.aegismesh.backend.alert.kafka.DetectionAlertMessage;
import com.aegismesh.backend.incident.IncidentService;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AlertService {

    private static final Logger log = LoggerFactory.getLogger(AlertService.class);
    private static final Set<String> SYNTHETIC_MODEL_TAGS = Set.of(
            "demo-simulated", "docker-validation-synthetic");

    private final AlertRepository repository;
    private final ApplicationEventPublisher events;
    private final RedisAlertState redisState;
    private final IncidentService incidentService;

    @PersistenceContext
    private EntityManager entityManager;

    public AlertService(
            AlertRepository repository,
            ApplicationEventPublisher events,
            RedisAlertState redisState,
            IncidentService incidentService
    ) {
        this.repository = repository;
        this.events = events;
        this.redisState = redisState;
        this.incidentService = incidentService;
    }

    /**
     * Persist a unique alert or merge a same-source, same-type detection into
     * its canonical alert during the configured deduplication window.
     */
    @Transactional
    public IngestResult ingest(DetectionAlertMessage message) {
        if (repository.existsByAlertId(message.alert_id())) {
            return new IngestResult(
                    repository.findByAlertId(message.alert_id()).orElseThrow(),
                    false
            );
        }
        redisState.recordActivity(message);
        String duplicateAlertId = redisState.findDeduplicatedAlertId(
                message.src_ip(), message.attack_type());
        if (duplicateAlertId != null) {
            var duplicate = repository.findByAlertId(duplicateAlertId);
            if (duplicate.isPresent()) {
                Alert merged = duplicate.get();
                merged.mergeOccurrence(message.timestamp(),
                        message.confidence(), Severity.fromConfidence(message.confidence()));
                repository.save(merged);
                incidentService.mergeDeduplicatedAlert(merged, message.timestamp());
                redisState.refreshDeduplication(
                        message.src_ip(), message.attack_type(), duplicateAlertId);
                return new IngestResult(merged, false);
            }
            redisState.releaseDeduplication(
                    message.src_ip(), message.attack_type(), duplicateAlertId);
        }
        if (!redisState.claimDeduplication(
                message.src_ip(), message.attack_type(), message.alert_id())) {
            String claimedAlertId = redisState.findDeduplicatedAlertId(
                    message.src_ip(), message.attack_type());
            if (claimedAlertId != null) {
                var duplicate = repository.findByAlertId(claimedAlertId);
                if (duplicate.isPresent()) {
                    Alert merged = duplicate.get();
                    merged.mergeOccurrence(message.timestamp(),
                            message.confidence(), Severity.fromConfidence(message.confidence()));
                    repository.save(merged);
                    incidentService.mergeDeduplicatedAlert(merged, message.timestamp());
                    redisState.refreshDeduplication(
                            message.src_ip(), message.attack_type(), claimedAlertId);
                    return new IngestResult(merged, false);
                }
            }
            throw new IllegalStateException("Alert deduplication claim is not yet available");
        }
        Alert alert = new Alert(
                message.alert_id(),
                message.event_id(),
                message.timestamp(),
                message.src_ip(),
                message.dst_ip(),
                message.attack_type(),
                message.confidence(),
                message.model_version(),
                Severity.fromConfidence(message.confidence())
        );
        try {
            repository.saveAndFlush(alert);
        } catch (DataIntegrityViolationException ex) {
            // Lost a race with a concurrent delivery of the same alert_id.
            redisState.releaseDeduplication(
                    message.src_ip(), message.attack_type(), message.alert_id());
            entityManager.clear();
            var existing = repository.findByAlertId(message.alert_id());
            if (existing.isPresent()) {
                return new IngestResult(existing.get(), false);
            }
            throw ex;
        }
        try {
            incidentService.correlateAlert(alert);
        } catch (RuntimeException ex) {
            redisState.releaseDeduplication(
                    message.src_ip(), message.attack_type(), message.alert_id());
            throw ex;
        }
        events.publishEvent(new AlertPersistedEvent(this, alert));
        log.info("Persisted alert {} ({} -> {}, {})",
                alert.getAlertId(), alert.getSrcIp(), alert.getDstIp(),
                alert.getAttackType());
        return new IngestResult(alert, true);
    }

    public record IngestResult(Alert alert, boolean created) {
    }

    public record AlertPersistedEvent(Object source, Alert alert) {
    }

    @Transactional(readOnly = true)
    public Page<Alert> search(
            String status,
            String severity,
            String attackType,
            String srcIp,
            String eventIdPrefix,
            String origin,
            Pageable pageable
    ) {
        Specification<Alert> spec = (root, query, cb) -> cb.conjunction();
        if (status != null && !status.isBlank()) {
            AlertStatus parsed = AlertStatus.valueOf(status.toUpperCase());
            spec = spec.and((root, query, cb) -> cb.equal(root.get("status"), parsed));
        }
        if (severity != null && !severity.isBlank()) {
            Severity parsed = Severity.valueOf(severity.toUpperCase());
            spec = spec.and((root, query, cb) -> cb.equal(root.get("severity"), parsed));
        }
        if (attackType != null && !attackType.isBlank()) {
            spec = spec.and((root, query, cb) ->
                    cb.like(cb.lower(root.get("attackType")),
                            "%" + attackType.toLowerCase() + "%"));
        }
        if (srcIp != null && !srcIp.isBlank()) {
            spec = spec.and((root, query, cb) -> cb.or(
                    cb.equal(root.get("srcIp"), srcIp),
                    cb.equal(root.get("dstIp"), srcIp)));
        }
        if (eventIdPrefix != null && !eventIdPrefix.isBlank()) {
            spec = spec.and((root, query, cb) -> cb.like(
                    root.get("eventId"), eventIdPrefix + "%"));
        }
        if (origin != null && !origin.isBlank()) {
            String normalizedOrigin = origin.trim().toLowerCase();
            if ("synthetic".equals(normalizedOrigin)) {
                spec = spec.and((root, query, cb) ->
                        root.get("modelVersion").in(SYNTHETIC_MODEL_TAGS));
            } else if ("model".equals(normalizedOrigin)) {
                spec = spec.and((root, query, cb) -> cb.and(
                        cb.isNotNull(root.get("modelVersion")),
                        cb.not(root.get("modelVersion").in(SYNTHETIC_MODEL_TAGS))));
            } else {
                throw new IllegalArgumentException(
                        "origin must be 'model' or 'synthetic'");
            }
        }
        return repository.findAll(spec, pageable);
    }

    @Transactional(readOnly = true)
    public java.util.Optional<Alert> findById(Long id) {
        return repository.findById(id);
    }

    @Transactional(readOnly = true)
    public java.util.List<Alert> recent(int limit) {
        return repository.findAll(
                org.springframework.data.domain.PageRequest.of(0, limit,
                        org.springframework.data.domain.Sort.by(
                                org.springframework.data.domain.Sort.Direction.DESC,
                                "createdAt"))
        ).getContent();
    }

    @Transactional
    public Alert updateStatus(Long id, AlertStatus status) {
        Alert alert = repository.findById(id)
                .orElseThrow(() -> new AlertNotFoundException(id));
        alert.setStatus(status);
        return repository.save(alert);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary() {
        Map<String, Object> byStatus = new LinkedHashMap<>();
        for (Object[] row : repository.countByStatus()) {
            byStatus.put(String.valueOf(row[0]), row[1]);
        }
        Map<String, Object> bySeverity = new LinkedHashMap<>();
        for (Object[] row : repository.countBySeverity()) {
            bySeverity.put(String.valueOf(row[0]), row[1]);
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("total", repository.count());
        result.put("byStatus", byStatus);
        result.put("bySeverity", bySeverity);
        result.put("last24h", repository.countSince(Instant.now().minusSeconds(86_400)));
        return result;
    }

    public static class AlertNotFoundException extends RuntimeException {
        public AlertNotFoundException(Long id) {
            super("Alert not found: " + id);
        }
    }
}
