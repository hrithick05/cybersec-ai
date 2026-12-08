package com.aegismesh.backend.tenant;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Validates tenant slugs arriving on unauthenticated channels (Kafka). A
 * message whose tenant does not resolve to a stored organization is poison
 * and must be dead-lettered by the caller.
 */
@Service
public class TenantDirectory {

    private final OrganizationRepository organizations;

    public TenantDirectory(OrganizationRepository organizations) {
        this.organizations = organizations;
    }

    @Transactional(readOnly = true)
    public boolean isKnownTenant(String slug) {
        return slug != null
                && Tenants.isValidSlug(slug)
                && organizations.existsBySlug(slug);
    }
}
