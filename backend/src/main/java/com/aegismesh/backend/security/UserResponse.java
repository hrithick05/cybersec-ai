package com.aegismesh.backend.security;

import java.time.Instant;

public record UserResponse(
        Long id,
        String username,
        AppRole role,
        boolean enabled,
        int failedLoginAttempts,
        Instant lockedUntil,
        Instant createdAt
) {
    public static UserResponse from(AppUser user) {
        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getRole(),
                user.isEnabled(),
                user.getFailedLoginAttempts(),
                user.getLockedUntil(),
                user.getCreatedAt()
        );
    }
}
