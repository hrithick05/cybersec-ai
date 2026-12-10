package com.aegismesh.backend.security;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtFilter;
    private final ServiceTokenAuthenticationFilter serviceTokenFilter;
    private final CorrelationIdFilter correlationIdFilter;

    public SecurityConfig(
            JwtAuthenticationFilter jwtFilter,
            ServiceTokenAuthenticationFilter serviceTokenFilter,
            CorrelationIdFilter correlationIdFilter
    ) {
        this.jwtFilter = jwtFilter;
        this.serviceTokenFilter = serviceTokenFilter;
        this.correlationIdFilter = correlationIdFilter;
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives(
                                "default-src 'self'; object-src 'none'; base-uri 'self'; "
                                        + "frame-ancestors 'self'; script-src 'self'; "
                                        + "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                        + "font-src 'self' data:; connect-src 'self' ws: wss:"))
                        .httpStrictTransportSecurity(hsts -> hsts
                                .includeSubDomains(true)
                                .maxAgeInSeconds(31_536_000))
                        .frameOptions(frame -> frame.sameOrigin()))
                .sessionManagement(sm -> sm.sessionCreationPolicy(
                        SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/auth/**").permitAll()
                        .requestMatchers("/ws/**").permitAll()
                        .requestMatchers("/actuator/health", "/error").permitAll()
                        .requestMatchers(HttpMethod.GET,
                                "/api/incidents/*", "/api/incidents/*/alerts",
                                "/api/alerts", "/api/alerts/*", "/api/ip-history/*")
                        .hasAnyRole("USER", "VIEWER", "ANALYST", "ADMIN", "PLATFORM_ADMIN", "SERVICE")
                        .requestMatchers(HttpMethod.GET, "/api/reports", "/api/reports/**")
                        .hasAnyRole("USER", "VIEWER", "ANALYST", "ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/reports")
                        .hasRole("SERVICE")
                        .requestMatchers(HttpMethod.GET, "/api/assets", "/api/assets/**")
                        .hasAnyRole("USER", "VIEWER", "ANALYST", "ADMIN", "PLATFORM_ADMIN", "SERVICE")
                        .requestMatchers(HttpMethod.POST, "/api/assets")
                        .hasAnyRole("ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.DELETE, "/api/assets/*")
                        .hasAnyRole("ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers("/api/platform/**")
                        .hasRole("PLATFORM_ADMIN")
                        .requestMatchers("/api/admin/**")
                        .hasAnyRole("ADMIN", "PLATFORM_ADMIN")
                        // Ingest data plane authenticates via X-Api-Key inside
                        // the controller; the key-management plane stays JWT.
                        .requestMatchers(HttpMethod.POST, "/api/ingest/events/**")
                        .permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/ingest/keys")
                        .hasAnyRole("USER", "VIEWER", "ANALYST", "ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/ingest/keys")
                        .hasAnyRole("ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.DELETE, "/api/ingest/keys/*")
                        .hasAnyRole("ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.GET,
                                "/api/evaluation/runs", "/api/evaluation/runs/*")
                        .hasAnyRole("ANALYST", "ADMIN", "VIEWER", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.POST,
                                "/api/evaluation/runs/*/clear")
                        .hasAnyRole("ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.PATCH, "/api/incidents/*/status")
                        .hasAnyRole("USER", "ANALYST", "ADMIN", "PLATFORM_ADMIN", "SERVICE")
                        .requestMatchers(HttpMethod.PUT, "/api/incidents/*/analysis")
                        .hasRole("SERVICE")
                        .requestMatchers(HttpMethod.PATCH, "/api/incidents/*/analysis-pending")
                        .hasRole("SERVICE")
                        .requestMatchers(HttpMethod.PATCH, "/api/incidents/*/agent-trace")
                        .hasRole("SERVICE")
                        .requestMatchers(HttpMethod.POST, "/api/incidents/analysis/retry-pending")
                        .hasAnyRole("ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/incidents/*/analysis/retry")
                        .hasAnyRole("ANALYST", "ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/blocked-ips/simulated")
                        .hasRole("SERVICE")
                        .requestMatchers(HttpMethod.POST, "/api/blocked-ips/dry-run")
                        .hasRole("SERVICE")
                        .requestMatchers(HttpMethod.POST, "/api/blocked-ips/*/rollback")
                        .hasRole("SERVICE")
                        .requestMatchers(HttpMethod.GET,
                                "/api/approvals", "/api/actions", "/api/actions/**",
                                "/api/blocked-ips", "/api/audit-logs")
                        .hasAnyRole("ANALYST", "ADMIN", "VIEWER", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/approvals/*/decision")
                        .hasAnyRole("ANALYST", "ADMIN", "PLATFORM_ADMIN")
                        .requestMatchers(HttpMethod.PATCH, "/api/actions/*/decision")
                        .hasAnyRole("ANALYST", "ADMIN", "PLATFORM_ADMIN")
                        .anyRequest().hasAnyRole("USER", "ANALYST", "ADMIN", "PLATFORM_ADMIN"))
                .exceptionHandling(eh -> eh
                        .authenticationEntryPoint((req, res, ex) ->
                                res.sendError(HttpServletResponse.SC_UNAUTHORIZED,
                                        "Authentication required"))
                        .accessDeniedHandler((req, res, ex) ->
                                res.sendError(HttpServletResponse.SC_FORBIDDEN)))
                .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(serviceTokenFilter, JwtAuthenticationFilter.class)
                .addFilterBefore(correlationIdFilter, ServiceTokenAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOriginPatterns(List.of("*"));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "OPTIONS"));
        config.setAllowedHeaders(List.of("*"));
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
}
