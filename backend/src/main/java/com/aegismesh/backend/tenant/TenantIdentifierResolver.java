package com.aegismesh.backend.tenant;

import org.hibernate.context.spi.CurrentTenantIdentifierResolver;

/**
 * Hibernate discriminator-multitenancy resolver. Every entity annotated with
 * {@code @TenantId} is automatically filtered by — and stamped with — the
 * tenant resolved from {@link TenantContext}. This is the single enforcement
 * point: repositories and services never add tenant predicates by hand.
 */
public class TenantIdentifierResolver implements CurrentTenantIdentifierResolver<String> {

    @Override
    public String resolveCurrentTenantIdentifier() {
        return TenantContext.get();
    }

    @Override
    public boolean validateExistingCurrentSessions() {
        return false;
    }
}
