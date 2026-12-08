package com.aegismesh.backend.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final AppUserRepository users;

    public JwtAuthenticationFilter(JwtService jwtService, AppUserRepository users) {
        this.jwtService = jwtService;
        this.users = users;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain
    ) throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        try {
            if (header != null && header.startsWith("Bearer ")) {
                String token = header.substring(7);
                if (jwtService.isValid(token)) {
                    String subject = jwtService.extractSubject(token);
                    String tokenRole = jwtService.extractRole(token);
                    users.findByUsername(subject)
                            .filter(AppUser::isEnabled)
                            .filter(user -> user.getRole().name().equals(tokenRole))
                            .ifPresent(user -> {
                                com.aegismesh.backend.tenant.TenantContext.set(
                                        user.getTenantId());
                                var auth = new UsernamePasswordAuthenticationToken(
                                        subject, null,
                                        List.of(new SimpleGrantedAuthority(
                                                "ROLE_" + user.getRole().name())));
                                SecurityContextHolder.getContext().setAuthentication(auth);
                            });
                }
            }
            chain.doFilter(request, response);
        } finally {
            com.aegismesh.backend.tenant.TenantContext.clear();
        }
    }
}
