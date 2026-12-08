package com.aegismesh.backend.incident;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

@Component
public class RedisIncidentState {

    private static final DefaultRedisScript<Long> DELETE_IF_VALUE_MATCHES =
            new DefaultRedisScript<>("""
                    if redis.call('GET', KEYS[1]) == ARGV[1] then
                      return redis.call('DEL', KEYS[1])
                    end
                    return 0
                    """, Long.class);

    private final StringRedisTemplate redis;
    private final Duration groupingWindow;

    public RedisIncidentState(
            StringRedisTemplate redis,
            @Value("${app.incidents.grouping-window-ms:300000}") long groupingWindowMs
    ) {
        if (groupingWindowMs <= 0) {
            throw new IllegalArgumentException("Incident grouping window must be greater than zero");
        }
        this.redis = redis;
        this.groupingWindow = Duration.ofMillis(groupingWindowMs);
    }

    public Long findOpenIncidentId(String srcIp) {
        String value = redis.opsForValue().get(openIncidentKey(srcIp));
        return value == null ? null : Long.valueOf(value);
    }

    public void rememberOpenIncident(String srcIp, Long incidentId) {
        redis.opsForValue().set(openIncidentKey(srcIp), incidentId.toString(), groupingWindow);
    }

    public void forgetOpenIncident(String srcIp, Long incidentId) {
        redis.execute(DELETE_IF_VALUE_MATCHES,
                List.of(openIncidentKey(srcIp)), incidentId.toString());
    }

    private static String openIncidentKey(String ip) {
        try {
            String digest = HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256")
                            .digest(ip.getBytes(StandardCharsets.UTF_8)));
            return "t:" + com.aegismesh.backend.tenant.TenantContext.get() + ":incident:open:" + digest;
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
