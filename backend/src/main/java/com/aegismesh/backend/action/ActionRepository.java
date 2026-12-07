package com.aegismesh.backend.action;

import java.time.Instant;
import java.util.Optional;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface ActionRepository
        extends JpaRepository<Action, Long>, JpaSpecificationExecutor<Action> {

    @Query("select a.status, count(a) from Action a group by a.status")
    java.util.List<Object[]> countByStatus();

    long countByStatusAndDecidedAtAfter(ActionStatus status, Instant since);

    Optional<Action> findByProposalId(String proposalId);

    boolean existsByIncident_IdAndStatus(Long incidentId, ActionStatus status);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select a from Action a where a.id = :id")
    Optional<Action> findByIdForUpdate(@Param("id") Long id);
}
