package com.aegismesh.backend.action;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.aegismesh.backend.incident.IncidentRepository;
import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.IncidentStatus;
import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.action.dto.ActionProposalEvent;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class ActionServiceTest {

    @Test
    void proposalEventIsPersistedOnceAndMovesIncidentToApproval() {
        ActionRepository actions = org.mockito.Mockito.mock(ActionRepository.class);
        IncidentRepository incidents = org.mockito.Mockito.mock(IncidentRepository.class);
        AuditLogRepository audit = org.mockito.Mockito.mock(AuditLogRepository.class);
        Incident incident = new Incident("SSH brute force", "Repeated failures",
                Severity.HIGH, 0.9);
        ReflectionTestUtils.setField(incident, "id", 42L);
        incident.setStatus(IncidentStatus.PENDING_APPROVAL);
        Action[] persisted = new Action[1];
        when(actions.findByProposalId("proposal-42"))
                .thenAnswer(call -> Optional.ofNullable(persisted[0]));
        when(incidents.findByIdForUpdate(42L)).thenReturn(Optional.of(incident));
        when(actions.save(any(Action.class))).thenAnswer(call -> {
            Action saved = call.getArgument(0);
            ReflectionTestUtils.setField(saved, "id", 100L);
            persisted[0] = saved;
            return saved;
        });
        when(incidents.save(any(Incident.class))).thenAnswer(call -> call.getArgument(0));
        ActionService service = new ActionService(actions, incidents, audit);
        ActionProposalEvent event = new ActionProposalEvent(
                "proposal-42", 42L, "BLOCK_IP", "8.8.8.8",
                "Repeated malicious login attempts.", "Potential shared-host impact.",
                List.of("Monitor only"), "SSH brute force", "Repeated failures",
                "HIGH", List.of("Multiple failed SSH logins"), "T1110",
                "Credential Access");

        Action created = service.propose(event);
        Action repeated = service.propose(event);

        assertThat(created).isSameAs(repeated);
        assertThat(created.getStatus()).isEqualTo(ActionStatus.PENDING);
        assertThat(created.getAlternatives()).containsExactly("Monitor only");
        assertThat(incident.getStatus()).isEqualTo(IncidentStatus.PENDING_APPROVAL);
        verify(actions).save(any(Action.class));
    }

    @Test
    void decisionIsAuditedOnceAndConflictingRepeatIsRejected() {
        ActionRepository actions = org.mockito.Mockito.mock(ActionRepository.class);
        IncidentRepository incidents = org.mockito.Mockito.mock(IncidentRepository.class);
        AuditLogRepository audit = org.mockito.Mockito.mock(AuditLogRepository.class);
        Action action = new Action(ActionType.BLOCK_IP, "8.8.8.8");
        ReflectionTestUtils.setField(action, "id", 12L);
        action.setProposalId("proposal-12");
        when(actions.findByIdForUpdate(12L)).thenReturn(Optional.of(action));
        when(actions.save(any(Action.class))).thenAnswer(call -> call.getArgument(0));
        when(audit.save(any(AuditLog.class))).thenAnswer(call -> call.getArgument(0));
        ActionService service = new ActionService(actions, incidents, audit);

        ActionService.DecisionOutcome applied = service.decide(
                12L, ActionStatus.APPROVED, "Reviewed and approved.", "analyst");
        ActionService.DecisionOutcome repeated = service.decide(
                12L, ActionStatus.APPROVED, "Reviewed and approved.", "analyst");

        assertThat(applied.newlyApplied()).isTrue();
        assertThat(repeated.newlyApplied()).isFalse();
        assertThat(action.getStatus()).isEqualTo(ActionStatus.APPROVED);
        verify(audit).save(any(AuditLog.class));
        verify(incidents, never()).save(any());
        assertThatThrownBy(() -> service.decide(
                12L, ActionStatus.REJECTED, "Changed decision.", "admin"))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void simulatedBlockRequiresApprovalAndIsIdempotent() {
        ActionRepository actions = org.mockito.Mockito.mock(ActionRepository.class);
        BlockedIpRepository blocked = org.mockito.Mockito.mock(BlockedIpRepository.class);
        Action action = new Action(ActionType.BLOCK_IP, "8.8.8.8");
        ReflectionTestUtils.setField(action, "id", 20L);
        action.setStatus(ActionStatus.APPROVED);
        when(actions.findByIdForUpdate(20L)).thenReturn(Optional.of(action));
        when(blocked.findByAction_Id(20L)).thenReturn(Optional.empty());
        when(blocked.save(any(BlockedIp.class))).thenAnswer(call -> call.getArgument(0));

        BlockedIpService service = new BlockedIpService(blocked, actions);
        var result = service.recordSimulatedBlock(20L);

        assertThat(result.target()).isEqualTo("8.8.8.8");
        assertThat(result.mode()).isEqualTo("SIMULATED");
        verify(blocked).save(any(BlockedIp.class));

        action.setStatus(ActionStatus.PENDING);
        assertThatThrownBy(() -> service.recordSimulatedBlock(20L))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void expiredAndRolledBackSimulatedBlocksAreNotActive() {
        ActionRepository actions = org.mockito.Mockito.mock(ActionRepository.class);
        BlockedIpRepository blocked = org.mockito.Mockito.mock(BlockedIpRepository.class);
        AuditLogRepository audit = org.mockito.Mockito.mock(AuditLogRepository.class);
        com.aegismesh.backend.tenant.OrganizationRepository organizations = org.mockito.Mockito.mock(
                com.aegismesh.backend.tenant.OrganizationRepository.class);

        Action action = new Action(ActionType.BLOCK_IP, "8.8.8.8");
        ReflectionTestUtils.setField(action, "id", 21L);
        action.setStatus(ActionStatus.APPROVED);
        BlockedIp block = new BlockedIp(action);
        ReflectionTestUtils.setField(block, "id", 22L);
        block.setExpiresAt(java.time.Instant.now().minusSeconds(60));
        when(actions.findByIdForUpdate(21L)).thenReturn(Optional.of(action));
        when(blocked.findByAction_Id(21L)).thenReturn(Optional.of(block));
        when(blocked.findAllByOrderByCreatedAtDesc(any(org.springframework.data.domain.Pageable.class)))
                .thenReturn(List.of(block));

        BlockedIpService service = new BlockedIpService(
                blocked, actions, audit, organizations);

        assertThat(service.list(100)).isEmpty();

        action.setStatus(ActionStatus.APPROVED);
        block.setExpiresAt(java.time.Instant.now().plusSeconds(3600));
        service.rollbackSimulatedBlock(21L);
        verify(blocked).delete(block);
        assertThat(action.getExecutionStatus()).isEqualTo("ROLLED_BACK");
        assertThat(action.getAfterState()).contains("\"blocked\":false");
    }

    @Test
    void disableAccountAndIsolateHostReturnClearUnimplementedRefusal() {
        ActionRepository actions = org.mockito.Mockito.mock(ActionRepository.class);
        IncidentRepository incidents = org.mockito.Mockito.mock(IncidentRepository.class);
        AuditLogRepository audit = org.mockito.Mockito.mock(AuditLogRepository.class);
        ActionService service = new ActionService(actions, incidents, audit);

        assertThatThrownBy(() -> service.propose(
                ActionType.DISABLE_ACCOUNT, "analyst@example.com",
                "HIGH", "Account", "User account response", null, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not implemented yet");

        assertThatThrownBy(() -> service.propose(
                ActionType.ISOLATE_HOST, "host-42",
                "HIGH", "Host", "Endpoint isolation", null, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not implemented yet");
    }
}
