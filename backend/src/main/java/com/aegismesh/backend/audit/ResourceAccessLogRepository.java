package com.aegismesh.backend.audit;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ResourceAccessLogRepository
        extends JpaRepository<ResourceAccessLog, Long> {
}
