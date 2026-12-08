package com.aegismesh.backend.security;

import com.aegismesh.backend.alert.dto.ApiError;
import jakarta.validation.Valid;
import java.security.Principal;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/users")
public class AdminUserController {

    private final AuthService authService;

    public AdminUserController(AuthService authService) {
        this.authService = authService;
    }

    @GetMapping
    public List<UserResponse> list() {
        return authService.listUsers(
                com.aegismesh.backend.tenant.TenantContext.get(), isPlatformAdmin());
    }

    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody CreateUserRequest request) {
        try {
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(authService.createUser(request,
                            com.aegismesh.backend.tenant.TenantContext.get(),
                            isPlatformAdmin()));
        } catch (AuthService.UserConflictException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiError.of(409, "Conflict", ex.getMessage(), "/api/admin/users"));
        } catch (AuthService.InvalidUserRequestException ex) {
            return ResponseEntity.badRequest()
                    .body(ApiError.of(400, "Bad Request", ex.getMessage(), "/api/admin/users"));
        }
    }

    @PatchMapping("/{id}")
    public ResponseEntity<?> update(
            @PathVariable long id,
            @Valid @RequestBody UpdateUserRequest request,
            Principal principal
    ) {
        if (id <= 0) {
            return ResponseEntity.badRequest()
                    .body(ApiError.of(400, "Bad Request", "id must be positive",
                            "/api/admin/users/" + id));
        }
        try {
            return ResponseEntity.ok(authService.updateUser(id, request, principal.getName(),
                    com.aegismesh.backend.tenant.TenantContext.get(), isPlatformAdmin()));
        } catch (AuthService.UserNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(),
                            "/api/admin/users/" + id));
        } catch (AuthService.UserConflictException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiError.of(409, "Conflict", ex.getMessage(),
                            "/api/admin/users/" + id));
        } catch (AuthService.InvalidUserRequestException ex) {
            return ResponseEntity.badRequest()
                    .body(ApiError.of(400, "Bad Request", ex.getMessage(),
                            "/api/admin/users/" + id));
        }
    }

    private static boolean isPlatformAdmin() {
        var auth = org.springframework.security.core.context.SecurityContextHolder
                .getContext().getAuthentication();
        return auth != null && auth.getAuthorities().stream().anyMatch(a ->
                a.getAuthority().equals("ROLE_PLATFORM_ADMIN"));
    }
}
