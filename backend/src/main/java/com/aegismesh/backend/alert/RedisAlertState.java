package com.aegismesh.backend.alert;

import com.aegismesh.backend.alert.kafka.DetectionAlertMessage;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

@Component
public class RedisAlertState {

    private static final DefaultRedisScript<Long> RECORD_ACTIVITY = new DefaultRedisScript<>("""
            local now = tonumber(ARGV[1])
            local cutoff = now - tonumber(ARGV[2])
            redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', cutoff)
            redis.call('ZADD', KEYS[1], now, ARGV[3])
            redis.call('PEXPIRE', KEYS[1], ARGV[4])
            local lastSeen = redis.call('GET', KEYS[2])
            if (not lastSeen) or tonumber(lastSeen) < tonumber(ARGV[6]) then
              redis.call('SET', KEYS[2], ARGV[6])
            end
            redis.call('EXPIRE', KEYS[2], ARGV[5])
            return redis.call('ZCARD', KEYS[1])
            """, Long.class);

    private static final DefaultRedisScript<Long> DELETE_IF_VALUE_MATCHES =
            new DefaultRedisScript<>("""
                    if redis.call('GET', KEYS[1]) == ARGV[1] then
                      return redis.call('DEL', KEYS[1])
                    end
                    return 0
                    """, Long.class);

    private static final DefaultRedisScript<Long> REFRESH_IF_VALUE_MATCHES =
            new DefaultRedisScript<>("""
                    if redis.call('GET', KEYS[1]) == ARGV[1] then
                      return redis.call('PEXPIRE', KEYS[1], ARGV[2])
                    end
                    return 0
                    """, Long.class);

    private final StringRedisTemplate redis;
    private final Duration deduplicationWindow;
    private final Duration ipCounterWindow;
    private final Duration ipHistoryTtl;

    public RedisAlertState(
            StringRedisTemplate redis,
            @Value("${app.incidents.alert-dedup-window-ms:60000}") long deduplicationWindowMs,
            @Value("${app.redis.ip-counter-window-ms:300000}") long ipCounterWindowMs,
            @Value("${app.redis.ip-history-ttl-seconds:2592000}") long ipHistoryTtlSeconds
    ) {
        this.redis = redis;
        this.deduplicationWindow = positiveDuration(deduplicationWindowMs, "alert dedup window");
        this.ipCounterWindow = positiveDuration(ipCounterWindowMs, "IP counter window");
        if (ipHistoryTtlSeconds <= 0) {
            throw new IllegalArgumentException("IP history TTL must be greater than zero");
        }
        this.ipHistoryTtl = Duration.ofSeconds(ipHistoryTtlSeconds);
    }

    public void recordActivity(DetectionAlertMessage alert) {
        long timestamp = System.currentTimeMillis();
        redis.execute(
                RECORD_ACTIVITY,
                List.of(ipEventsKey(alert.src_ip()), ipLastSeenKey(alert.src_ip())),
                Long.toString(timestamp),
                Long.toString(ipCounterWindow.toMillis()),
                alert.alert_id(),
                Long.toString(Math.max(ipHistoryTtl.toMillis(), ipCounterWindow.toMillis())),
                Long.toString(ipHistoryTtl.toSeconds()),
                Long.toString(alert.timestamp().toEpochMilli())
        );
    }

    public String findDeduplicatedAlertId(String srcIp, String attackType) {
        return redis.opsForValue().get(deduplicationKey(srcIp, attackType));
    }

    public boolean claimDeduplication(String srcIp, String attackType, String alertId) {
        return Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(
                deduplicationKey(srcIp, attackType), alertId, deduplicationWindow));
    }

    public void releaseDeduplication(String srcIp, String attackType, String alertId) {
        redis.execute(DELETE_IF_VALUE_MATCHES,
                List.of(deduplicationKey(srcIp, attackType)), alertId);
    }

    public void refreshDeduplication(String srcIp, String attackType, String alertId) {
        redis.execute(REFRESH_IF_VALUE_MATCHES,
                List.of(deduplicationKey(srcIp, attackType)),
                alertId, Long.toString(deduplicationWindow.toMillis()));
    }

    public IpHistory getIpHistory(String srcIp) {
        long now = System.currentTimeMillis();
        long cutoff = now - ipCounterWindow.toMillis();
        String key = ipEventsKey(srcIp);
        Long count = redis.opsForZSet().count(key, cutoff, now);
        var ids = redis.opsForZSet().rangeByScore(key, cutoff, now);
        List<String> alertIds = ids == null ? List.of() : new ArrayList<>(ids);
        String rawLastSeen = redis.opsForValue().get(ipLastSeenKey(srcIp));
        Instant lastSeen = rawLastSeen == null
                ? null : Instant.ofEpochMilli(Long.parseLong(rawLastSeen));
        return new IpHistory(srcIp, count == null ? 0 : count, lastSeen, alertIds);
    }

    public record IpHistory(
            String srcIp,
            long rollingCount,
            Instant lastSeen,
            List<String> alertIds
    ) {
    }

    private static Duration positiveDuration(long value, String name) {
        if (value <= 0) {
            throw new IllegalArgumentException(name + " must be greater than zero");
        }
        return Duration.ofMillis(value);
    }

    private static String ipEventsKey(String ip) {
        return "t:" + com.aegismesh.backend.tenant.TenantContext.get() + ":ip:" + digest(ip) + ":events";
    }

    private static String ipLastSeenKey(String ip) {
        return "t:" + com.aegismesh.backend.tenant.TenantContext.get() + ":ip:" + digest(ip) + ":last_seen";
    }

    private static String deduplicationKey(String ip, String attackType) {
        return "t:" + com.aegismesh.backend.tenant.TenantContext.get() + ":alert:dedup:" + digest(ip + "\u0000" + attackType);
    }

    private static String digest(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256")
                            .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
