package com.aegismesh.backend.action;

import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.IncidentRepository;
import com.aegismesh.backend.action.dto.ActionProposalEvent;
import com.aegismesh.backend.incident.IncidentStatus;
import com.aegismesh.backend.tenant.OrganizationRepository;
import com.aegismesh.backend.tenant.TenantContext;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ActionService {

    private static final Logger log = LoggerFactory.getLogger(ActionService.class);

    private final ActionRepository repository;
    private final IncidentRepository incidentRepository;
    private final AuditLogRepository auditLogRepository;
    private OrganizationRepository organizationRepository;

    public ActionService(
            ActionRepository repository,
            IncidentRepository incidentRepository,
            AuditLogRepository auditLogRepository
    ) {
        this.repository = repository;
        this.incidentRepository = incidentRepository;
        this.auditLogRepository = auditLogRepository;
    }

    @Autowired
    public ActionService(
            ActionRepository repository,
            IncidentRepository incidentRepository,
            AuditLogRepository auditLogRepository,
            OrganizationRepository organizationRepository
    ) {
        this(repository, incidentRepository, auditLogRepository);
        this.organizationRepository = organizationRepository;
    }

    private boolean actionEnabledForTenant(ActionType type) {
        if (type == ActionType.BLOCK_IP) {
            if (organizationRepository == null) {
                return true;
            }
            return organizationRepository.findBySlug(TenantContext.get())
                    .map(org -> org.getEnabledResponseActions().contains(type.name()))
                    .orElse(false);
        }
        if (organizationRepository == null) {
            return false;
        }
        String tenant = TenantContext.get();
        return organizationRepository.findBySlug(tenant)
                .map(org -> org.getEnabledResponseActions().contains(type.name()))
                .orElse(false);
    }

    @Transactional
    public Action propose(ActionType type, String target, String tier,
                          String blastRadius, String reason, String criticVerdict,
                          Long incidentId) {
        if (type == ActionType.DISABLE_ACCOUNT || type == ActionType.ISOLATE_HOST) {
            throw new IllegalArgumentException(
                    type.name() + " is not implemented yet");
        }
        if (type == ActionType.DISABLE_ACCOUNT || type == ActionType.ISOLATE_HOST) {
            throw new IllegalArgumentException(
                    type.name() + " is not implemented yet");
        }
        if (!actionEnabledForTenant(type)) {
            throw new IllegalArgumentException("Action type is not enabled for this tenant");
        }
        if (type == ActionType.BLOCK_IP && !ActionTargetValidator.isPublicIp(target)) {
            throw new IllegalArgumentException("BLOCK_IP target must be public");
        }
        Action action = new Action(type, target);
        action.setTier(tier);
        action.setBlastRadius(blastRadius);
        action.setReason(reason);
        action.setRisk(blastRadius);
        action.setCriticVerdict(criticVerdict);
        if (incidentId != null) {
            Incident incident = incidentRepository.findById(incidentId)
                    .orElseThrow(() -> new IncidentNotFoundException(incidentId));
            action.setIncident(incident);
            if (incident.getStatus() == com.aegismesh.backend.incident.IncidentStatus.OPEN
                    || incident.getStatus() == com.aegismesh.backend.incident.IncidentStatus.INVESTIGATING) {
                incident.setStatus(com.aegismesh.backend.incident.IncidentStatus.PENDING_APPROVAL);
            }
        }
        Action saved = repository.save(action);
        log.info("Proposed action {} ({}) on {}", saved.publicId(), type, target);
        return saved;
    }

    @Transactional
    public Action propose(ActionProposalEvent event) {
        Optional<Action> existing = repository.findByProposalId(event.proposalId());
        if (existing.isPresent()) {
            Action saved = existing.get();
            if (saved.getIncident() != null
                    && saved.getIncident().getId().equals(event.incidentId())
                    && saved.getActionType().name().equalsIgnoreCase(event.actionType())
                    && saved.getTarget().equals(event.target())
                    && Objects.equals(saved.getReason(), event.reasoning())
                    && Objects.equals(saved.getRisk(), event.risk())
                    && saved.getAlternatives().equals(event.alternatives())) {
                return saved;
            }
            throw new IllegalStateException(
                    "Proposal id was reused with different action data: " + event.proposalId());
        }
        ActionType type;
        try {
            type = ActionType.valueOf(event.actionType().toUpperCase());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Unknown proposed action type", ex);
        }
        if (type == ActionType.DISABLE_ACCOUNT || type == ActionType.ISOLATE_HOST) {
            throw new IllegalArgumentException(type.name() + " is not implemented yet");
        }
        if (!actionEnabledForTenant(type)) {
            throw new IllegalArgumentException("Action type is not enabled for this tenant");
        }
        if (type == ActionType.BLOCK_IP) {
            if (!ActionTargetValidator.isPublicIp(event.target())) {
                throw new IllegalArgumentException("Proposed action is not permitted");
            }
        } else {
            throw new IllegalArgumentException("Proposed action is not permitted");
        }
        Incident incident = incidentRepository.findByIdForUpdate(event.incidentId())
                .orElseThrow(() -> new IncidentNotFoundException(event.incidentId()));
        if (incident.getStatus() != IncidentStatus.OPEN
                && incident.getStatus() != IncidentStatus.INVESTIGATING
                && incident.getStatus() != IncidentStatus.PENDING_APPROVAL) {
            throw new IllegalArgumentException(
                    "Incident cannot accept a proposal from status " + incident.getStatus());
        }
        if (repository.existsByIncident_IdAndStatus(
                incident.getId(), ActionStatus.PENDING)) {
            throw new IllegalArgumentException(
                    "Incident already has a pending response proposal");
        }
        Action action = new Action(type, event.target());
        action.setProposalId(event.proposalId());
        action.setTier(event.severity());
        action.setBlastRadius(event.risk());
        action.setRisk(event.risk());
        action.setReason(event.reasoning());
        action.setAlternatives(event.alternatives());
        action.setIncident(incident);
        Action saved = repository.save(action);
        incident.setAnalysisEvidence(event.evidence());
        if (event.mitreTechnique() != null) {
            incident.setMitreTechnique(event.mitreTechnique());
        }
        if (event.tactic() != null) {
            incident.setTactic(event.tactic());
        }
        incident.setStatus(IncidentStatus.PENDING_APPROVAL);
        incidentRepository.save(incident);
        log.info("Persisted proposed action {} for incident {}",
                saved.publicId(), incident.publicId());
        return saved;
    }

    @Transactional(readOnly = true)
    public Page<Action> search(String status, Pageable pageable) {
        Specification<Action> spec = (root, query, cb) -> cb.conjunction();
        if (status != null && !status.isBlank()) {
            ActionStatus parsed = ActionStatus.valueOf(status.toUpperCase());
            spec = spec.and((root, query, cb) -> cb.equal(root.get("status"), parsed));
        }
        return repository.findAll(spec, pageable);
    }

    @Transactional(readOnly = true)
    public Optional<Action> findById(Long id) {
        return repository.findById(id);
    }

    @Transactional(readOnly = true)
    public List<Action> decidedSince(Instant since) {
        return repository.findAll(
                (root, query, cb) -> cb.and(
                        cb.or(
                                cb.equal(root.get("status"), ActionStatus.APPROVED),
                                cb.equal(root.get("status"), ActionStatus.REJECTED)),
                        cb.greaterThanOrEqualTo(root.get("decidedAt"), since)
                ),
                org.springframework.data.domain.Sort.by(
                        org.springframework.data.domain.Sort.Direction.DESC, "decidedAt")
        );
    }

    /**
     * Record an accountable decision. The comment is mandatory — it is the
     * audit trail for who approved or rejected a bounded action.
     */
    @Transactional
    public DecisionOutcome decide(
            Long id, ActionStatus decision, String comment, String decidedBy
    ) {
        Action action = repository.findByIdForUpdate(id)
                .orElseThrow(() -> new ActionNotFoundException(id));
        if (decision != ActionStatus.APPROVED && decision != ActionStatus.REJECTED) {
            throw new IllegalArgumentException("Decision must be APPROVED or REJECTED");
        }
        if (action.getStatus() != ActionStatus.PENDING) {
            if (action.getStatus() == decision
                    && Objects.equals(action.getDecisionComment(), comment)) {
                return new DecisionOutcome(action, false);
            }
            throw new IllegalStateException(
                    "Action " + action.publicId() + " already decided: " + action.getStatus());
        }
        action.setStatus(decision);
        action.setDecisionComment(comment);
        action.setDecidedBy(decidedBy);
        action.setDecidedAt(Instant.now());
        Action saved = repository.save(action);
        auditLogRepository.save(new AuditLog(saved, decidedBy, comment));
        log.info("Action {} {} by {}", saved.publicId(), decision, decidedBy);
        return new DecisionOutcome(saved, true);
    }

    public record DecisionOutcome(Action action, boolean newlyApplied) {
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
        result.put("pending", byStatus.getOrDefault("PENDING", 0L));
        return result;
    }

    public static class ActionNotFoundException extends RuntimeException {
        public ActionNotFoundException(Long id) {
            super("Action not found: " + id);
        }
    }

    public static class IncidentNotFoundException extends RuntimeException {
        public IncidentNotFoundException(Long id) {
            super("Incident not found: " + id);
        }
    }
}
