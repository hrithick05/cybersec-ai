package com.aegismesh.backend.action;

import com.aegismesh.backend.action.dto.BlockedIpResponse;
import java.util.List;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class BlockedIpService {

    private final BlockedIpRepository blockedIpRepository;
    private final ActionRepository actionRepository;

    public BlockedIpService(
            BlockedIpRepository blockedIpRepository,
            ActionRepository actionRepository
    ) {
        this.blockedIpRepository = blockedIpRepository;
        this.actionRepository = actionRepository;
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
        return BlockedIpResponse.from(blockedIpRepository.save(new BlockedIp(action)));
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
