package com.aegismesh.backend.security;

import java.time.Duration;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class LoginRateLimiter {

    private static final int MAX_TRACKED_ADDRESSES = 10_000;

    private final int limit;
    private final long windowMs;
    private final Map<String, Bucket> buckets = new HashMap<>();
    private long calls;

    public LoginRateLimiter(
            @Value("${app.auth.login-rate-limit:10}") int limit,
            @Value("${app.auth.login-rate-window-ms:60000}") long windowMs
    ) {
        if (limit < 1 || windowMs < 1) {
            throw new IllegalArgumentException("Login rate-limit settings must be positive");
        }
        this.limit = limit;
        this.windowMs = windowMs;
    }

    public synchronized boolean tryAcquire(String remoteAddress) {
        long now = System.currentTimeMillis();
        calls++;
        if (calls % 128 == 0) {
            removeExpired(now);
        }
        String key = remoteAddress == null || remoteAddress.isBlank()
                ? "unknown" : remoteAddress;
        Bucket bucket = buckets.get(key);
        if (bucket == null || now - bucket.startedAt() >= windowMs) {
            if (bucket == null && buckets.size() >= MAX_TRACKED_ADDRESSES) {
                removeExpired(now);
                if (buckets.size() >= MAX_TRACKED_ADDRESSES) {
                    return false;
                }
            }
            buckets.put(key, new Bucket(now, 1));
            return true;
        }
        if (bucket.attempts() >= limit) {
            return false;
        }
        buckets.put(key, new Bucket(bucket.startedAt(), bucket.attempts() + 1));
        return true;
    }

    public long retryAfterSeconds() {
        return Math.max(1, Duration.ofMillis(windowMs).toSeconds());
    }

    private void removeExpired(long now) {
        Iterator<Map.Entry<String, Bucket>> iterator = buckets.entrySet().iterator();
        while (iterator.hasNext()) {
            if (now - iterator.next().getValue().startedAt() >= windowMs) {
                iterator.remove();
            }
        }
    }

    private record Bucket(long startedAt, int attempts) {
    }
}
