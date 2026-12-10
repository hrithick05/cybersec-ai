package com.aegismesh.backend.incident;

import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface IncidentRepository
        extends JpaRepository<Incident, Long>, JpaSpecificationExecutor<Incident> {

    java.util.Optional<Incident> findFirstBySrcIpAndStatusOrderByLastSeenDesc(
            String srcIp, IncidentStatus status);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select i from Incident i where i.id = :id")
    Optional<Incident> findByIdForUpdate(@Param("id") Long id);

    Page<Incident> findByStatusAndAnalysisPendingTrueOrderByUpdatedAtAsc(
            IncidentStatus status, Pageable pageable);

    @Query("select i.status, count(i) from Incident i group by i.status")
    java.util.List<Object[]> countByStatus();

    @Query("select distinct i from Incident i join i.alerts a "
            + "where a.eventId like :prefix")
    java.util.List<Incident> findByAlertEventIdLike(@Param("prefix") String prefix);

    @Query("select a.eventId, i.id from Incident i join i.alerts a "
            + "where a.eventId like :prefix")
    java.util.List<Object[]> findEventIdIncidentIdPairs(
            @Param("prefix") String prefix);
}
