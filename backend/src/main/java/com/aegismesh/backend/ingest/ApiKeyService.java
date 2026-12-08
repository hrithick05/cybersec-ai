package com.aegismesh.backend.ingest;

import com.aegismesh.backend.tenant.TenantContext;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Issues, resolves, and revokes per-tenant ingestion API keys.
 *
 * Keys look like {@code amk_<tenant>_<48 hex chars>}; only the SHA-256 hash
 * is persisted. Resolution always derives the tenant from the stored row —
 * a key can never authenticate as a different tenant.
 */
@Service
public class ApiKeyService {

    public static final String KEY_PREFIX = "amk";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int SECRET_BYTES = 24;

    private final TenantApiKeyRepository repository;

    public ApiKeyService(TenantApiKeyRepository repository) {
        this.repository = repository;
    }

    public record IssuedKey(TenantApiKey key, String plaintext) {
    }

    @Transactional
    public IssuedKey create(String name, Integer rateLimitRpm) {
        String tenant = TenantContext.get();
        if (name == null || name.isBlank() || name.length() > 128) {
            throw new IllegalArgumentException("Key name must be 1-128 characters");
        }
        if (rateLimitRpm != null && (rateLimitRpm < 1 || rateLimitRpm > 1_000_000)) {
            throw new IllegalArgumentException("rateLimitRpm must be within [1, 1000000]");
        }
        byte[] secret = new byte[SECRET_BYTES];
        RANDOM.nextBytes(secret);
        String secretHex = HexFormat.of().formatHex(secret);
        String plaintext = KEY_PREFIX + "_" + tenant + "_" + secretHex;
        TenantApiKey key = repository.save(new TenantApiKey(
                tenant, name.trim(), plaintext.substring(0, 16),
                hash(plaintext), rateLimitRpm));
        return new IssuedKey(key, plaintext);
    }

    @Transactional(readOnly = true)
    public List<TenantApiKey> listForCurrentTenant() {
        return repository.findByTenantIdOrderByCreatedAtDesc(TenantContext.get());
    }

    @Transactional
    public TenantApiKey revoke(long id) {
        TenantApiKey key = repository.findById(id)
                .orElseThrow(() -> new KeyNotFoundException(id));
        if (!key.getTenantId().equals(TenantContext.get())) {
            // Do not leak cross-tenant existence.
            throw new KeyNotFoundException(id);
        }
        key.revoke();
        return key;
    }

    /**
     * Resolves a plaintext key to its tenant. Returns {@code null} for
     * unknown, malformed, or revoked keys. Touches {@code last_used_at}.
     */
    @Transactional
    public ResolvedKey resolve(String plaintext) {
        if (plaintext == null || plaintext.length() < 20 || plaintext.length() > 128) {
            return null;
        }
        TenantApiKey key = repository.findByKeyHash(hash(plaintext)).orElse(null);
        if (key == null || !key.isActive()) {
            return null;
        }
        key.touch();
        return new ResolvedKey(key.getId(), key.getTenantId(), key.getRateLimitRpm());
    }

    public record ResolvedKey(long id, String tenantId, Integer rateLimitRpm) {
    }

    public static final class KeyNotFoundException extends RuntimeException {
        public KeyNotFoundException(long id) {
            super("API key not found: " + id);
        }
    }

    private static String hash(String plaintext) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(
                    digest.digest(plaintext.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
