package com.aegismesh.backend.security;

import java.time.Duration;
import java.time.Instant;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private static final Pattern USERNAME_PATTERN =
            Pattern.compile("^[a-z][a-z0-9._-]{2,63}$");

    private final AppUserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final String dummyPasswordHash;
    private final int maxFailedAttempts;
    private final Duration lockout;

    public AuthService(
            AppUserRepository users,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            @Value("${app.auth.max-failed-attempts:5}") int maxFailedAttempts,
            @Value("${app.auth.lockout-ms:900000}") long lockoutMs
    ) {
        if (maxFailedAttempts < 1 || lockoutMs < 1) {
            throw new IllegalArgumentException("Account lockout settings must be positive");
        }
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockout = Duration.ofMillis(lockoutMs);
        this.dummyPasswordHash = passwordEncoder.encode("constant-time-login-check-value");
    }

    @Transactional
    public LoginResult authenticate(String username, String password) {
        if (password.getBytes(StandardCharsets.UTF_8).length > 72) {
            passwordEncoder.matches("invalid-overlength-password", dummyPasswordHash);
            return LoginResult.invalid();
        }
        String normalized = normalize(username);
        AppUser user = users.findByUsernameForUpdate(normalized).orElse(null);
        if (user == null) {
            passwordEncoder.matches(password, dummyPasswordHash);
            return LoginResult.invalid();
        }
        Instant now = Instant.now();
        if (!user.isEnabled() || user.isLockedAt(now)) {
            passwordEncoder.matches(password, user.getPasswordHash());
            return LoginResult.invalid();
        }
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            user.recordFailedLogin(maxFailedAttempts, lockout);
            return LoginResult.invalid();
        }
        user.clearFailedLogins();
        String role = user.getRole().name();
        return new LoginResult(true, jwtService.generateToken(user.getUsername(), role), role);
    }

    @Transactional
    public void bootstrapUser(String username, String password, AppRole role) {
        if (username == null || username.isBlank() || password == null || password.isBlank()) {
            return;
        }
        validatePasswordLength(password, true);
        String normalized = normalize(username);
        if (!USERNAME_PATTERN.matcher(normalized).matches()) {
            throw new IllegalStateException("Configured bootstrap username is invalid");
        }
        if (users.findByUsername(normalized).isEmpty()) {
            users.save(new AppUser(
                    normalized,
                    passwordEncoder.encode(password),
                    role
            ));
        }
    }

    @Transactional(readOnly = true)
    public List<UserResponse> listUsers() {
        return users.findAll().stream()
                .sorted((left, right) -> left.getUsername().compareTo(right.getUsername()))
                .map(UserResponse::from)
                .toList();
    }

    @Transactional
    public UserResponse createUser(CreateUserRequest request) {
        String username = normalize(request.username());
        if (!USERNAME_PATTERN.matcher(username).matches()) {
            throw new InvalidUserRequestException("Username has an invalid format");
        }
        if (users.findByUsername(username).isPresent()) {
            throw new UserConflictException("Username is already in use");
        }
        validatePasswordLength(request.password(), false);
        AppUser user = users.save(new AppUser(
                username,
                passwordEncoder.encode(request.password()),
                request.role()
        ));
        return UserResponse.from(user);
    }

    @Transactional
    public UserResponse updateUser(long id, UpdateUserRequest request, String actor) {
        if (request.role() == null && request.enabled() == null) {
            throw new InvalidUserRequestException(
                    "At least one of role or enabled must be provided");
        }
        List<AppUser> enabledAdmins =
                users.findEnabledByRoleForUpdate(AppRole.ADMIN);
        AppUser user = users.findByIdForUpdate(id)
                .orElseThrow(() -> new UserNotFoundException(id));
        AppRole nextRole = request.role() == null ? user.getRole() : request.role();
        boolean nextEnabled = request.enabled() == null
                ? user.isEnabled() : request.enabled();
        boolean removesAdmin = user.isEnabled()
                && user.getRole() == AppRole.ADMIN
                && (!nextEnabled || nextRole != AppRole.ADMIN);
        if (removesAdmin && enabledAdmins.size() <= 1) {
            throw new UserConflictException("At least one enabled administrator is required");
        }
        if (user.getUsername().equals(normalize(actor))
                && (!nextEnabled || nextRole != AppRole.ADMIN)) {
            throw new UserConflictException("An administrator cannot disable or demote themselves");
        }
        user.setRole(nextRole);
        user.setEnabled(nextEnabled);
        return UserResponse.from(user);
    }

    private static String normalize(String username) {
        return username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
    }

    private static void validatePasswordLength(String password, boolean bootstrap) {
        int bytes = password.getBytes(StandardCharsets.UTF_8).length;
        if (password.length() < 12 || bytes > 72) {
            String message = "Passwords must contain at least 12 characters and no more than 72 UTF-8 bytes";
            if (bootstrap) {
                throw new IllegalStateException("Configured bootstrap " + message.toLowerCase(Locale.ROOT));
            }
            throw new InvalidUserRequestException(message);
        }
    }

    public record LoginResult(boolean authenticated, String token, String role) {
        public static LoginResult invalid() {
            return new LoginResult(false, null, null);
        }
    }

    public static final class InvalidUserRequestException extends RuntimeException {
        public InvalidUserRequestException(String message) {
            super(message);
        }
    }

    public static final class UserConflictException extends RuntimeException {
        public UserConflictException(String message) {
            super(message);
        }
    }

    public static final class UserNotFoundException extends RuntimeException {
        public UserNotFoundException(long id) {
            super("User not found: " + id);
        }
    }
}
