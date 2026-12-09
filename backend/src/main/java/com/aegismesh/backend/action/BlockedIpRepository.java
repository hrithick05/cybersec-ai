package com.aegismesh.backend.action;

import java.util.List;
import java.util.Optional;
import java.time.Instant;
import java.util.Optional;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface BlockedIpRepository extends JpaRepository<BlockedIp, Long> {

    Optional<BlockedIp> findByAction_Id(Long actionId);

    List<BlockedIp> findAllByOrderByCreatedAtDesc(Pageable pageable);

    long deleteByExpiresAtBefore(Instant expiresAt);
}
