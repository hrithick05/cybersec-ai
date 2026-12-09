package com.aegismesh.backend.action;

import com.aegismesh.backend.action.dto.BlockedIpResponse;
import com.aegismesh.backend.action.dto.AdapterExecutionRequest;
import com.aegismesh.backend.tenant.OrganizationRepository;
import com.aegismesh.backend.tenant.TenantContext;
import java.time.Instant;
import java.util.List;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class BlockedIpService {

    private final BlockedIpRepository blockedIpRepository;
    private final ActionRepository actionRepository;
    private final AuditLogRepository auditLogRepository;
    private final OrganizationRepository organizationRepository;

    public BlockedIpService(
            BlockedIpRepository blockedIpRepository,
            ActionRepository actionRepository
    ) {
        this.blockedIpRepository = blockedIpRepository;
        this.actionRepository = actionRepository;
        this.auditLogRepository = null;
        this.organizationRepository = null;
    }

    @Autowired
    public BlockedIpService(
            BlockedIpRepository blockedIpRepository,
            ActionRepository actionRepository,
            AuditLogRepository auditLogRepository,
            OrganizationRepository organizationRepository
    ) {
        this.blockedIpRepository = blockedIpRepository;
        this.actionRepository = actionRepository;
        this.auditLogRepository = auditLogRepository;
        this.organizationRepository = organizationRepository;
    }

    @Transactional
    public BlockedIpResponse recordSimulatedBlock(Long actionId) {
        Action action = actionRepository.findByIdForUpdate(actionId)
                .orElseThrow(() -> new ActionService.ActionNotFoundException(actionId));
        if (action.getStatus() != ActionStatus.APPROVED
                || action.getActionType() != ActionType.BLOCK_IP
                || !ActionTargetValidator.isPublicIp(action.getTarget())) {
            throw new IllegalStateException("Only an approved public-IP BLOCK_IP can be simulated");
        }
        var existing = blockedIpRepository.findByAction_Id(actionId);
        if (existing.isPresent()) {
            if (!existing.get().getTarget().equals(action.getTarget())) {
                throw new IllegalStateException("Action already has a different simulated target");
            }
            return BlockedIpResponse.from(existing.get());
        }
        BlockedIp block = new BlockedIp(action);
        block.setAdapterMode("SIMULATED");
        block.setBeforeState("{\"blocked\":false}");
        block.setAfterState("{\"blocked\":true,\"target\":\"" + action.getTarget() + "\",\"real\":false}");
        block.setRollbackPayload("{\"operation\":\"REMOVE_SIMULATED_BLOCK\",\"target\":\"" + action.getTarget() + "\"}");
        block.setExpiresAt(resolveExpiry(action));
        action.setAdapterMode("SIMULATED");
        action.setBeforeState(block.getBeforeState());
        action.setAfterState(block.getAfterState());
        action.setRollbackPayload(block.getRollbackPayload());
        action.setRollbackPath("REMOVE_SIMULATED_BLOCK");
        action.setExpiresAt(block.getExpiresAt());
        action.setExecutionStatus("EXECUTED");
        actionRepository.save(action);
        return BlockedIpResponse.from(blockedIpRepository.save(block));
    }

    @Transactional
    public AuditLog recordDryRun(AdapterExecutionRequest request) {
        Action action = actionRepository.findByIdForUpdate(request.actionId())
                .orElseThrow(() -> new ActionService.ActionNotFoundException(request.actionId()));
        if (action.getStatus() != ActionStatus.APPROVED
                || action.getActionType() != ActionType.BLOCK_IP) {
            throw new IllegalStateException("Only an approved BLOCK_IP can generate a dry-run");
        }
        action.setAdapterMode("DRY_RUN");
        action.setBeforeState(request.beforeState());
        action.setAfterState(request.afterState());
        action.setRollbackPayload(request.rollbackPayload());
        action.setRollbackPath(request.rollbackPath());
        action.setExpiresAt(resolveExpiry(action));
        action.setExecutionStatus("DRY_RUN_RECORDED");
        actionRepository.save(action);
        if (auditLogRepository == null) {
            throw new IllegalStateException("Audit log repository is unavailable");
        }
        AuditLog audit = new AuditLog(action, "AegisMesh response adapter",
                "Approved BLOCK_IP dry-run command generated; no command was executed.");
        audit.withExecution(
                "DRY_RUN",
                request.beforeState(),
                request.afterState(),
                request.rollbackPayload(),
                request.rollbackPath(),
                action.getExpiresAt());
        return auditLogRepository.save(audit);
    }

    private Instant resolveExpiry(Action action) {
        int ttl = 3600;
        if (organizationRepository != null) {
            ttl = organizationRepository.findBySlug(
                    action.getTenantId() == null ? TenantContext.get() : action.getTenantId())
                    .map(org -> org.getResponseBlockTtlSeconds())
                    .orElse(ttl);
        }
        return Instant.now().plusSeconds(Math.max(1, ttl));
    }

    @Transactional(readOnly = true)
    public List<BlockedIpResponse> list(int limit) {
        int bounded = Math.min(Math.max(limit, 1), 500);
        return blockedIpRepository.findAllByOrderByCreatedAtDesc(
                        PageRequest.of(0, bounded, Sort.by(Sort.Direction.DESC, "createdAt")))
                .stream()
                .map(BlockedIpResponse::from)
                .toList();
    }
}
