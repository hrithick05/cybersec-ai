package com.aegismesh.backend.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class ServiceTokenAuthenticationFilter extends OncePerRequestFilter {

    private final String serviceToken;

    public ServiceTokenAuthenticationFilter(
            @Value("${app.auth.service-token:}") String serviceToken
    ) {
        this.serviceToken = serviceToken == null ? "" : serviceToken;
    }

    @PostConstruct
    void validateServiceToken() {
        if (serviceToken.length() < 32
                || !serviceToken.equals(serviceToken.trim())
                || serviceToken.isBlank()) {
            throw new IllegalStateException(
                    "INVESTIGATION_SERVICE_TOKEN must contain at least 32 characters");
        }
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain
    ) throws ServletException, IOException {
        String provided = request.getHeader("X-Service-Token");
        try {
            if (!serviceToken.isBlank() && provided != null
                    && MessageDigest.isEqual(
                            serviceToken.getBytes(StandardCharsets.UTF_8),
                            provided.getBytes(StandardCharsets.UTF_8))) {
                String tenant = request.getHeader("X-Tenant-Id");
                if (tenant != null
                        && com.aegismesh.backend.tenant.Tenants.isValidSlug(tenant)) {
                    com.aegismesh.backend.tenant.TenantContext.set(tenant);
                }
                var authentication = new UsernamePasswordAuthenticationToken(
                        "investigation-agent", null,
                        List.of(new SimpleGrantedAuthority("ROLE_SERVICE")));
                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
            chain.doFilter(request, response);
        } finally {
            com.aegismesh.backend.tenant.TenantContext.clear();
        }
    }
}
