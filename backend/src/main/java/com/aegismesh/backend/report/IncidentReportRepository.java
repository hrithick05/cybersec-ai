package com.aegismesh.backend.report;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IncidentReportRepository extends JpaRepository<IncidentReport, Long> {

    Optional<IncidentReport> findByIncident_Id(Long incidentId);

    @EntityGraph(attributePaths = "incident")
    List<IncidentReport> findAllByOrderByCreatedAtDesc();

    List<IncidentReport> findByIncident_IdIn(java.util.Collection<Long> incidentIds);
}
