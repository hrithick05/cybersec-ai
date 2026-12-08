package com.aegismesh.backend.tenant;

/**
 * Thread-local holder for the tenant (organization slug) of the unit of work
 * currently executing. Populated by the web filters for HTTP requests and by
 * the Kafka consumers for streamed messages; read by the Hibernate tenant
 * identifier resolver, Redis key builders, and WebSocket broadcasting.
 */
public final class TenantContext {

    public static final String DEFAULT_TENANT = Organization.DEFAULT_SLUG;

    private static final ThreadLocal<String> CURRENT = new ThreadLocal<>();

    private TenantContext() {
    }

    public static String get() {
        String tenant = CURRENT.get();
        return tenant == null || tenant.isBlank() ? DEFAULT_TENANT : tenant;
    }

    public static String getOrNull() {
        return CURRENT.get();
    }

    public static void set(String tenant) {
        if (tenant == null || tenant.isBlank()) {
            CURRENT.remove();
        } else {
            CURRENT.set(tenant);
        }
    }

    public static void clear() {
        CURRENT.remove();
    }
}
