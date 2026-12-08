package com.aegismesh.backend.tenant;

import java.util.regex.Pattern;

/** Validation helpers for tenant slugs carried by JWTs, headers and Kafka payloads. */
public final class Tenants {

    private static final Pattern SLUG = Pattern.compile("^[a-z0-9][a-z0-9-]{0,62}$");

    private Tenants() {
    }

    public static boolean isValidSlug(String slug) {
        return slug != null && SLUG.matcher(slug).matches();
    }
}
