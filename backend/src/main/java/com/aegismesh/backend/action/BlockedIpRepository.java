package com.aegismesh.backend.action;

import java.util.List;
import java.util.Optional;
import java.time.Instant;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface BlockedIpRepository extends JpaRepository<BlockedIp, Long> {

    Optional<BlockedIp> findByAction_Id(Long actionId);

    List<BlockedIp> findAllByOrderByCreatedAtDesc(Pageable pageable);

    @Modifying
    @Query("delete from BlockedIp b where b.expiresAt is not null and b.expiresAt < :expiresAt")
    long deleteByExpiresAtBefore(@Param("expiresAt") Instant expiresAt);
}
