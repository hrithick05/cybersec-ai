package com.aegismesh.backend.alert;

import java.time.Instant;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface AlertRepository
        extends JpaRepository<Alert, Long>, JpaSpecificationExecutor<Alert> {

    boolean existsByAlertId(String alertId);

    java.util.Optional<Alert> findByAlertId(String alertId);

    java.util.List<Alert> findByEventIdStartingWith(String eventIdPrefix);

    @Query("select a.status, count(a) from Alert a group by a.status")
    java.util.List<Object[]> countByStatus();

    @Query("select a.severity, count(a) from Alert a group by a.severity")
    java.util.List<Object[]> countBySeverity();

    @Query("select count(a) from Alert a where a.createdAt >= :since")
    long countSince(@Param("since") Instant since);
}
