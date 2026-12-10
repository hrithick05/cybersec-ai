package com.aegismesh.backend.incident;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.springframework.core.env.Environment;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
public class BulkRetryRateLimiter {

    static final int MAX_INCIDENTS_PER_UTC_DAY = 5;
    static final Duration BATCH_COOLDOWN = Duration.ofMinutes(15);
    private static final DefaultRedisScript<Long> RESERVE_SCRIPT =
            new DefaultRedisScript<>("""
                    local used = tonumber(redis.call('GET', KEYS[1]) or '0')
                    local requested = tonumber(ARGV[1])
                    if used + requested > tonumber(ARGV[2]) then return 0 end
                    if redis.call('EXISTS', KEYS[2]) == 1 then return -1 end
                    redis.call('INCRBY', KEYS[1], requested)
                    redis.call('EXPIRE', KEYS[1], ARGV[4])
                    redis.call('SET', KEYS[2], '1', 'EX', ARGV[3])
                    return 1
                    """, Long.class);

    private final StringRedisTemplate redis;
    private final Clock clock;
    private final boolean unlimited;

    @Autowired
    public BulkRetryRateLimiter(StringRedisTemplate redis, Environment environment) {
        this(redis, Clock.systemUTC(), unlimitedEnabled(environment));
    }

    BulkRetryRateLimiter(StringRedisTemplate redis, Clock clock) {
        this(redis, clock, false);
    }

    BulkRetryRateLimiter(StringRedisTemplate redis, Clock clock, boolean unlimited) {
        this.redis = redis;
        this.clock = clock;
        this.unlimited = unlimited;
    }

    /**
     * Dev-only escape hatch: {@code AEGISMESH_DEV_BULK_RETRY_UNLIMITED=true}
     * is honored only under the {@code local} or {@code dev} Spring profile
     * (the launcher sets {@code local}). In any other profile the flag is
     * ignored so the daily budget and cooldown always apply.
     */
    static boolean unlimitedEnabled(Environment environment) {
        if (environment == null) {
            return false;
        }
        boolean devProfile = Arrays.stream(environment.getActiveProfiles())
                .anyMatch(profile ->
                        profile.equalsIgnoreCase("local")
                                || profile.equalsIgnoreCase("dev"));
        return devProfile
                && "true".equalsIgnoreCase(environment.getProperty(
                        "AEGISMESH_DEV_BULK_RETRY_UNLIMITED", ""));
    }

    public void reserve(int requested) {
        reserve(requested, "aegismesh:bulk-retry:cooldown");
    }

    public void reserveSingle() {
        reserve(1, "aegismesh:bulk-retry:cooldown");
    }

    public long providerCooldownRemainingSeconds(String error, Instant updatedAt) {
        if (error == null || updatedAt == null) {
            return 0;
        }
        String normalized = error.toLowerCase(Locale.ROOT);
        if (!normalized.contains("429")
                || !(normalized.contains("rate limit")
                || normalized.contains("free-models-per-day"))) {
            return 0;
        }
        Instant retryAt = updatedAt.plus(BATCH_COOLDOWN);
        return Math.max(0, Duration.between(clock.instant(), retryAt).toSeconds());
    }

    private void reserve(int requested, String cooldownKey) {
        if (unlimited) {
            return;
        }
        Instant now = clock.instant();
        LocalDate utcDate = LocalDate.ofInstant(now, ZoneOffset.UTC);
        long secondsUntilReset = Duration.between(
                now, utcDate.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant())
                .toSeconds();
        Long result = redis.execute(
                RESERVE_SCRIPT,
                List.of(
                        "aegismesh:bulk-retry:daily:" + utcDate,
                        cooldownKey),
                Integer.toString(requested),
                Integer.toString(MAX_INCIDENTS_PER_UTC_DAY),
                Long.toString(BATCH_COOLDOWN.toSeconds()),
                Long.toString(Math.max(1, secondsUntilReset)));
        if (result == null) {
            throw new IllegalStateException("Bulk retry budget reservation returned no result");
        }
        if (result == 0) {
            throw new BulkRetryRateLimitException(
                    "Investigation retry budget exhausted: at most 5 incidents per UTC day",
                    secondsUntilReset);
        }
        if (result == -1) {
            throw new BulkRetryRateLimitException(
                    "An investigation retry was reserved recently; wait at least 15 minutes",
                    BATCH_COOLDOWN.toSeconds());
        }
        if (result != 1) {
            throw new IllegalStateException("Unexpected bulk retry budget result: " + result);
        }
    }

    public static class BulkRetryRateLimitException extends RuntimeException {
        private final long retryAfterSeconds;

        public BulkRetryRateLimitException(String message) {
            this(message, BATCH_COOLDOWN.toSeconds());
        }

        public BulkRetryRateLimitException(String message, long retryAfterSeconds) {
            super(message);
            this.retryAfterSeconds = Math.max(1, retryAfterSeconds);
        }

        public long retryAfterSeconds() {
            return retryAfterSeconds;
        }
    }
}
