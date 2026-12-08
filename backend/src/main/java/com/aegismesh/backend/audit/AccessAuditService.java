package com.aegismesh.backend.audit;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

/**
 * Writes {@link ResourceAccessLog} entries for reads of sensitive resources.
 * The actor is taken from the current security context (JWT user or the
 * service token used by the AI service); the tenant is stamped automatically
 * by Hibernate's {@code @TenantId} from {@code TenantContext}.
 */
@Service
public class AccessAuditService {

    private final ResourceAccessLogRepository repository;

    public AccessAuditService(ResourceAccessLogRepository repository) {
        this.repository = repository;
    }

    public void logRead(String resourceType, String resourceId) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String actor = auth != null && auth.isAuthenticated() && auth.getName() != null
                ? auth.getName()
                : "anonymous";
        repository.save(new ResourceAccessLog(actor, resourceType, resourceId));
    }
}
