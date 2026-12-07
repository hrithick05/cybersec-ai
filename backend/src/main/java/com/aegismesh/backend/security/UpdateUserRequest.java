package com.aegismesh.backend.security;

public record UpdateUserRequest(AppRole role, Boolean enabled) {
}
