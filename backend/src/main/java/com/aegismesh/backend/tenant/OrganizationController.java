package com.aegismesh.backend.tenant;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Platform-level organization management. Restricted to PLATFORM_ADMIN by
 * SecurityConfig ({@code /api/platform/**}); tenant data stays scoped by the
 * Hibernate tenant discriminator.
 */
@RestController
@RequestMapping("/api/platform/organizations")
public class OrganizationController {

    private static final Pattern SLUG_PATTERN =
            Pattern.compile("^[a-z0-9][a-z0-9-]{0,62}$");

    private final OrganizationRepository organizations;

    public OrganizationController(OrganizationRepository organizations) {
        this.organizations = organizations;
    }

    public record OrganizationResponse(Long id, String slug, String name,
                                       Instant createdAt) {
        static OrganizationResponse from(Organization org) {
            return new OrganizationResponse(
                    org.getId(), org.getSlug(), org.getName(), org.getCreatedAt());
        }
    }

    public record CreateOrganizationRequest(
            @NotBlank @Size(max = 64) String slug,
            @NotBlank @Size(max = 128) String name
    ) {
    }

    @GetMapping
    public List<OrganizationResponse> list() {
        return organizations.findAll().stream()
                .sorted((a, b) -> a.getSlug().compareTo(b.getSlug()))
                .map(OrganizationResponse::from)
                .toList();
    }

    @PostMapping
    public ResponseEntity<?> create(
            @Valid @RequestBody CreateOrganizationRequest request
    ) {
        String slug = request.slug().trim().toLowerCase(java.util.Locale.ROOT);
        if (!SLUG_PATTERN.matcher(slug).matches()) {
            return ResponseEntity.badRequest().body(Map.of(
                    "error", "slug must be lowercase alphanumeric with dashes"));
        }
        if (organizations.existsBySlug(slug)) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of(
                    "error", "Organization slug already exists"));
        }
        Organization saved = organizations.save(new Organization(slug, request.name().trim()));
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(OrganizationResponse.from(saved));
    }
}
