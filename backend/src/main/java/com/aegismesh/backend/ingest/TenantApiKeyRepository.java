package com.aegismesh.backend.ingest;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface TenantApiKeyRepository extends JpaRepository<TenantApiKey, Long> {

    Optional<TenantApiKey> findByKeyHash(String keyHash);

    List<TenantApiKey> findByTenantIdOrderByCreatedAtDesc(String tenantId);
}
