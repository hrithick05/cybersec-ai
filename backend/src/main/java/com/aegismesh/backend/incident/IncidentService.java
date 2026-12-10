package com.aegismesh.backend.incident;

import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.AlertRepository;
import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.incident.dto.IncidentAnalysisRequest;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class IncidentService {

    private static final Logger log = LoggerFactory.getLogger(IncidentService.class);

    private final IncidentRepository repository;
    private final AlertRepository alertRepository;
    private final RedisIncidentState redisState;
    private final ApplicationEventPublisher events;
    private final Duration groupingWindow;
    private final ObjectMapper objectMapper;

    @PersistenceContext
    private EntityManager entityManager;

    public IncidentService(
            IncidentRepository repository,
            AlertRepository alertRepository,
            RedisIncidentState redisState,
            ApplicationEventPublisher events,
            ObjectMapper objectMapper,
            @Value("${app.incidents.grouping-window-ms:300000}") long groupingWindowMs
    ) {
        if (groupingWindowMs <= 0) {
            throw new IllegalArgumentException("Incident grouping window must be greater than zero");
        }
        this.repository = repository;
        this.alertRepository = alertRepository;
        this.redisState = redisState;
        this.events = events;
        this.objectMapper = objectMapper;
        this.groupingWindow = Duration.ofMillis(groupingWindowMs);
    }

    @Transactional
    public Incident create(String title, String summary, Severity severity,
                           List<Long> alertIds) {
        Incident incident = new Incident(
                title, summary,
                severity != null ? severity : Severity.MEDIUM, 0.0);
        if (alertIds != null) {
            Set<String> sourceIps = new HashSet<>();
            for (Long alertId : alertIds) {
                alertRepository.findById(alertId).ifPresent(alert -> {
                    incident.addAlert(alert);
                    sourceIps.add(alert.getSrcIp());
                });
            }
            if (sourceIps.size() == 1) {
                incident.setSrcIp(sourceIps.iterator().next());
            }
            recomputeFromAlerts(incident);
        }
        try {
            repository.saveAndFlush(incident);
        } catch (DataIntegrityViolationException ex) {
            entityManager.clear();
            throw ex;
        }
        if (incident.getSrcIp() != null && incident.getStatus() == IncidentStatus.OPEN) {
            redisState.rememberOpenIncident(incident.getSrcIp(), incident.getId());
        }
        publishCreated(incident);
        initAlerts(incident);
        log.info("Created incident {} ({})", incident.publicId(), incident.getTitle());
        return incident;
    }

    @Transactional
    public Incident linkAlert(Long incidentId, Long alertId) {
        Incident incident = repository.findById(incidentId)
                .orElseThrow(() -> new IncidentNotFoundException(incidentId));
        Alert alert = alertRepository.findById(alertId)
                .orElseThrow(() -> new AlertNotFoundException(alertId));
        incident.addAlert(alert);
        if (incident.getSrcIp() == null) {
            incident.setSrcIp(alert.getSrcIp());
        }
        recomputeFromAlerts(incident);
        Incident saved = repository.save(incident);
        initAlerts(saved);
        return saved;
    }

    @Transactional
    public Incident correlateAlert(Alert alert) {
        String srcIp = alert.getSrcIp();
        Incident candidate = findOpenCandidate(srcIp);

        if (candidate != null && IncidentGroupingPolicy.shouldAttach(
                candidate.getStatus(), candidate.getSrcIp(), candidate.getLastSeen(),
                srcIp, alert.getAlertTimestamp(), groupingWindow)) {
            candidate.addAlert(alert);
            recomputeFromAlerts(candidate);
            Incident saved = repository.save(candidate);
            redisState.rememberOpenIncident(srcIp, saved.getId());
            initAlerts(saved);
            return saved;
        }

        Incident created = new Incident(
                alert.getAttackType() + " from " + srcIp,
                "Automatically grouped alerts from " + srcIp + ".",
                alert.getSeverity(),
                alert.getConfidence());
        created.setSrcIp(srcIp);
        created.addAlert(alert);
        recomputeFromAlerts(created);
        Incident saved = repository.saveAndFlush(created);
        redisState.rememberOpenIncident(srcIp, saved.getId());
        publishCreated(saved);
        initAlerts(saved);
        log.info("Created incident {} for source {}", saved.publicId(), srcIp);
        return saved;
    }

    @Transactional
    public Incident mergeDeduplicatedAlert(Alert alert, Instant timestamp) {
        Incident candidate = findOpenCandidate(alert.getSrcIp());
        if (candidate != null && IncidentGroupingPolicy.shouldAttach(
                candidate.getStatus(), candidate.getSrcIp(), candidate.getLastSeen(),
                alert.getSrcIp(), timestamp, groupingWindow)) {
            candidate.recordAlertOccurrence(alert, timestamp);
            recomputeFromAlerts(candidate);
            Incident saved = repository.save(candidate);
            redisState.rememberOpenIncident(alert.getSrcIp(), saved.getId());
            initAlerts(saved);
            return saved;
        }
        return correlateAlert(alert);
    }

    @Transactional(readOnly = true)
    public Page<Incident> search(String status, String severity, Pageable pageable) {
        Specification<Incident> spec = (root, query, cb) -> cb.conjunction();
        if (status != null && !status.isBlank()) {
            IncidentStatus parsed = IncidentStatus.valueOf(status.toUpperCase());
            spec = spec.and((root, query, cb) -> cb.equal(root.get("status"), parsed));
        }
        if (severity != null && !severity.isBlank()) {
            Severity parsed = Severity.valueOf(severity.toUpperCase());
            spec = spec.and((root, query, cb) -> cb.equal(root.get("severity"), parsed));
        }
        Page<Incident> result = repository.findAll(spec, pageable);
        result.forEach(this::initAlerts);
        return result;
    }

    @Transactional(readOnly = true)
    public java.util.Optional<Incident> findById(Long id) {
        return repository.findById(id).map(this::initAlerts);
    }

    @Transactional
    public Incident updateStatus(Long id, IncidentStatus status) {
        Incident incident = repository.findById(id)
                .orElseThrow(() -> new IncidentNotFoundException(id));
        incident.setStatus(status);
        Incident saved = repository.save(incident);
        if (status == IncidentStatus.OPEN && saved.getSrcIp() != null) {
            redisState.rememberOpenIncident(saved.getSrcIp(), saved.getId());
        } else if (saved.getSrcIp() != null) {
            redisState.forgetOpenIncident(saved.getSrcIp(), saved.getId());
        }
        initAlerts(saved);
        return saved;
    }

    @Transactional
    public Incident applyAnalysis(Long id, IncidentAnalysisRequest request) {
        Incident incident = repository.findById(id)
                .orElseThrow(() -> new IncidentNotFoundException(id));
        incident.setAnalysis(request.analysis());
        incident.setMitreTechnique(request.mitreTechnique());
        incident.setTactic(request.tactic());
        incident.setSeverity(request.severity());
        incident.setAnalysisConfidence(request.analysisConfidence());
        incident.setSeverityJustification(request.severityJustification());
        incident.setAnalysisEvidence(request.evidence());
        incident.setAgentTrace(serializeAgentTrace(request.agentTrace()));
        incident.setAnalysisPending(false);
        if (incident.getStatus() == IncidentStatus.INVESTIGATING) {
            incident.setStatus(IncidentStatus.OPEN);
        }
        Incident saved = repository.save(incident);
        initAlerts(saved);
        return saved;
    }

    private String serializeAgentTrace(List<Map<String, Object>> agentTrace) {
        if (agentTrace == null || agentTrace.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(agentTrace);
        } catch (JsonProcessingException ex) {
            throw new IllegalArgumentException("agentTrace is not serializable", ex);
        }
    }

    @Transactional
    public Incident updateAgentTrace(Long id, List<Map<String, Object>> agentTrace) {
        Incident incident = repository.findById(id)
                .orElseThrow(() -> new IncidentNotFoundException(id));
        incident.setAgentTrace(serializeAgentTrace(agentTrace));
        return repository.save(incident);
    }

    @Transactional
    public Incident updateAnalysisPending(Long id, boolean analysisPending) {
        return updateAnalysisPending(id, analysisPending, null);
    }

    @Transactional
    public Incident updateAnalysisPending(
            Long id, boolean analysisPending, String analysisError) {
        Incident incident = repository.findById(id)
                .orElseThrow(() -> new IncidentNotFoundException(id));
        incident.setAnalysisPending(analysisPending);
        incident.setAnalysisError(analysisPending ? analysisError : null);
        Incident saved = repository.save(incident);
        initAlerts(saved);
        return saved;
    }

    @Transactional(readOnly = true)
    public List<Incident> findRetryablePending(int limit) {
        return repository.findByStatusAndAnalysisPendingTrueOrderByUpdatedAtAsc(
                IncidentStatus.OPEN, PageRequest.of(0, limit)).getContent();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary() {
        Map<String, Object> byStatus = new LinkedHashMap<>();
        for (Object[] row : repository.countByStatus()) {
            byStatus.put(String.valueOf(row[0]), row[1]);
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("total", repository.count());
        result.put("byStatus", byStatus);
        return result;
    }

    /**
     * Force-initialize the lazy alerts collection inside the transaction so
     * DTO mapping after the session closes cannot hit LazyInitializationException
     * (spring.jpa.open-in-view is disabled).
     */
    private Incident initAlerts(Incident incident) {
        incident.getAlerts().size();
        return incident;
    }

    private void publishCreated(Incident incident) {
        events.publishEvent(new IncidentCreatedEvent(
                incident.getId(),
                incident.publicId(),
                incident.getSrcIp(),
                incident.getTitle(),
                incident.getSeverity(),
                incident.getCreatedAt(),
                incident.getTenantId() != null
                        ? incident.getTenantId()
                        : com.aegismesh.backend.tenant.TenantContext.get()));
    }

    private Incident findOpenCandidate(String srcIp) {
        Long cachedIncidentId = redisState.findOpenIncidentId(srcIp);
        Incident candidate = cachedIncidentId == null
                ? null : repository.findById(cachedIncidentId).orElse(null);
        if (candidate == null) {
            if (cachedIncidentId != null) {
                redisState.forgetOpenIncident(srcIp, cachedIncidentId);
            }
            return repository.findFirstBySrcIpAndStatusOrderByLastSeenDesc(
                    srcIp, IncidentStatus.OPEN).orElse(null);
        }
        return candidate;
    }

    /** Severity = highest linked alert severity; confidence = max alert confidence. */
    private void recomputeFromAlerts(Incident incident) {
        if (incident.getAlerts().isEmpty()) {
            return;
        }
        // Severity enum is ordered most-severe-first (CRITICAL=0 … LOW=3),
        // so the "highest" severity is the smallest ordinal.
        Severity highest = Severity.LOW;
        double maxConfidence = 0.0;
        for (Alert alert : incident.getAlerts()) {
            if (alert.getSeverity().ordinal() < highest.ordinal()) {
                highest = alert.getSeverity();
            }
            maxConfidence = Math.max(maxConfidence, alert.getConfidence());
        }
        incident.setSeverity(highest);
        incident.setConfidence(maxConfidence);
    }

    public static class IncidentNotFoundException extends RuntimeException {
        public IncidentNotFoundException(Long id) {
            super("Incident not found: " + id);
        }
    }

    public static class AlertNotFoundException extends RuntimeException {
        public AlertNotFoundException(Long id) {
            super("Alert not found: " + id);
        }
    }
}
