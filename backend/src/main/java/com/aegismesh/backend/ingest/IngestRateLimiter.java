package com.aegismesh.backend.ingest;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Fixed-window per-key rate limiter for the ingestion API. In-memory and
 * per-instance — sufficient for the current single-node deployment; swap
 * for a Redis-backed limiter if the backend scales horizontally.
 */
@Component
public class IngestRateLimiter {

    private static final int MAX_TRACKED_KEYS = 50_000;

    private final int defaultLimit;
    private final long windowMs;
    private final Map<Long, Bucket> buckets = new HashMap<>();
    private long calls;

    public IngestRateLimiter(
            @Value("${app.ingest.rate-limit-per-minute:600}") int defaultLimit,
            @Value("${app.ingest.rate-window-ms:60000}") long windowMs
    ) {
        if (defaultLimit < 1 || windowMs < 1) {
            throw new IllegalArgumentException("Ingest rate-limit settings must be positive");
        }
        this.defaultLimit = defaultLimit;
        this.windowMs = windowMs;
    }

    public synchronized boolean tryAcquire(long keyId, Integer keyLimitRpm) {
        int limit = keyLimitRpm != null ? keyLimitRpm : defaultLimit;
        long now = System.currentTimeMillis();
        calls++;
        if (calls % 256 == 0) {
            removeExpired(now);
        }
        Bucket bucket = buckets.get(keyId);
        if (bucket == null || now - bucket.startedAt() >= windowMs) {
            if (buckets.size() >= MAX_TRACKED_KEYS && bucket == null) {
                removeExpired(now);
                if (buckets.size() >= MAX_TRACKED_KEYS) {
                    buckets.clear();
                }
            }
            buckets.put(keyId, new Bucket(now, 1));
            return true;
        }
        if (bucket.count() >= limit) {
            return false;
        }
        buckets.put(keyId, new Bucket(bucket.startedAt(), bucket.count() + 1));
        return true;
    }

    private void removeExpired(long now) {
        Iterator<Map.Entry<Long, Bucket>> it = buckets.entrySet().iterator();
        while (it.hasNext()) {
            if (now - it.next().getValue().startedAt() >= windowMs) {
                it.remove();
            }
        }
    }

    private record Bucket(long startedAt, int count) {
    }
}
