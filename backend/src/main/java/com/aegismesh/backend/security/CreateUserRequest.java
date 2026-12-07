package com.aegismesh.backend.security;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record CreateUserRequest(
        @NotBlank
        @Pattern(regexp = "^[a-zA-Z][a-zA-Z0-9._-]{2,63}$")
        String username,
        @NotBlank @Size(min = 12, max = 72) String password,
        @NotNull AppRole role
) {
}
