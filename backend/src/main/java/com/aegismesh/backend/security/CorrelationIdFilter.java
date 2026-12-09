package com.aegismesh.backend.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.slf4j.MDC;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class CorrelationIdFilter extends OncePerRequestFilter {

    private static final Pattern SAFE_ID = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Pattern INCIDENT_PATH =
            Pattern.compile("^/api/incidents/([0-9]+)(?:/.*)?$");

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain
    ) throws ServletException, IOException {
        String oldCorrelation = MDC.get("correlationId");
        String oldIncident = MDC.get("incident_id");
        String oldTenant = MDC.get("tenant");
        String incidentId = safeValue(request.getHeader("X-Incident-ID"));
        if (incidentId == null) {
            Matcher path = INCIDENT_PATH.matcher(request.getRequestURI());
            if (path.matches()) {
                incidentId = path.group(1);
            }
        }
        String correlationId = safeValue(request.getHeader("X-Correlation-ID"));
        if (correlationId == null) {
            correlationId = incidentId == null ? UUID.randomUUID().toString() : incidentId;
        }
        MDC.put("correlationId", correlationId);
        MDC.put("tenant", com.aegismesh.backend.tenant.TenantContext.get());
        if (incidentId != null) {
            MDC.put("incident_id", incidentId);
        }
        response.setHeader("X-Correlation-ID", correlationId);
        try {
            chain.doFilter(request, response);
        } finally {
            restore("correlationId", oldCorrelation);
            restore("incident_id", oldIncident);
            restore("tenant", oldTenant);
        }
    }

    private static String safeValue(String value) {
        return value != null && SAFE_ID.matcher(value).matches() ? value : null;
    }

    private static void restore(String key, String value) {
        if (value == null) {
            MDC.remove(key);
        } else {
            MDC.put(key, value);
        }
    }
}
