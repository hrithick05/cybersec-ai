package com.aegismesh.backend.tenant;

import org.springframework.data.jpa.repository.JpaRepository;

public interface OrganizationRepository extends JpaRepository<Organization, Long> {

    java.util.Optional<Organization> findBySlug(String slug);

    boolean existsBySlug(String slug);
}
