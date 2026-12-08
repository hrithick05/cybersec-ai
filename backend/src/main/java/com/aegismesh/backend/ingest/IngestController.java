package com.aegismesh.backend.ingest;

import com.aegismesh.backend.alert.dto.ApiError;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Tenant-authenticated log/event ingestion (Phase 3).
 *
 * {@code POST /api/ingest/events/{eventClass}} accepts a JSON body (single
 * record, array, or {@code {"events": [...]}}) or a {@code text/plain} body
 * of newline-delimited records. Each record is wrapped in an envelope
 * {@code {event_class, tenant_id, received_at, raw}} and published to the
 * per-class Kafka topic {@code events.<event_class>}. The tenant is derived
 * exclusively from the API key — the payload cannot select a tenant.
 *
 * Key management ({@code /api/ingest/keys}) is JWT-authenticated and
 * tenant-scoped; only ADMIN/PLATFORM_ADMIN may issue or revoke keys.
 */
@RestController
@RequestMapping("/api/ingest")
public class IngestController {

    private static final Logger log = LoggerFactory.getLogger(IngestController.class);
    private static final int MAX_RECORDS_PER_REQUEST = 1_000;
    private static final int MAX_BODY_BYTES = 4 * 1024 * 1024;

    private final ApiKeyService apiKeys;
    private final IngestRateLimiter rateLimiter;
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;

    public IngestController(
            ApiKeyService apiKeys,
            IngestRateLimiter rateLimiter,
            KafkaTemplate<String, String> kafkaTemplate,
            ObjectMapper objectMapper
    ) {
        this.apiKeys = apiKeys;
        this.rateLimiter = rateLimiter;
        this.kafkaTemplate = kafkaTemplate;
        this.objectMapper = objectMapper;
    }

    public enum EventClass {
        NETWORK_FLOW("network_flow"),
        AUTH_LOG("auth_log"),
        FIREWALL_ALERT("firewall_alert"),
        ENDPOINT_EVENT("endpoint_event"),
        SERVER_LOG("server_log");

        private final String slug;

        EventClass(String slug) {
            this.slug = slug;
        }

        public String slug() {
            return slug;
        }

        public String topic() {
            return "events." + slug;
        }

        public static EventClass fromSlug(String value) {
            for (EventClass candidate : values()) {
                if (candidate.slug.equalsIgnoreCase(value)) {
                    return candidate;
                }
            }
            return null;
        }
    }

    // -- data plane (API-key auth, no JWT) ---------------------------------

    @PostMapping(value = "/events/{eventClass}",
            consumes = {MediaType.APPLICATION_JSON_VALUE, MediaType.TEXT_PLAIN_VALUE})
    public ResponseEntity<?> ingestEvents(
            @PathVariable String eventClass,
            @RequestHeader(value = "X-Api-Key", required = false) String apiKey,
            @RequestBody String body
    ) {
        EventClass eventClassEnum = EventClass.fromSlug(eventClass);
        if (eventClassEnum == null) {
            return error(HttpStatus.BAD_REQUEST, "Unknown event class: " + eventClass);
        }
        ApiKeyService.ResolvedKey key = apiKeys.resolve(apiKey);
        if (key == null) {
            return error(HttpStatus.UNAUTHORIZED, "Invalid or revoked API key");
        }
        if (!rateLimiter.tryAcquire(key.id(), key.rateLimitRpm())) {
            return error(HttpStatus.TOO_MANY_REQUESTS, "Ingestion rate limit exceeded");
        }
        if (body == null || body.isEmpty()) {
            return error(HttpStatus.BAD_REQUEST, "Empty request body");
        }
        if (body.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_BODY_BYTES) {
            return error(HttpStatus.PAYLOAD_TOO_LARGE, "Request body too large");
        }

        List<JsonNode> records;
        try {
            records = extractRecords(body);
        } catch (IllegalArgumentException ex) {
            return error(HttpStatus.BAD_REQUEST, ex.getMessage());
        }
        if (records.isEmpty()) {
            return error(HttpStatus.BAD_REQUEST, "No events in request body");
        }
        if (records.size() > MAX_RECORDS_PER_REQUEST) {
            return error(HttpStatus.BAD_REQUEST,
                    "Too many events per request (max " + MAX_RECORDS_PER_REQUEST + ")");
        }

        String receivedAt = Instant.now().toString();
        int published = 0;
        for (JsonNode raw : records) {
            ObjectNode envelope = objectMapper.createObjectNode();
            envelope.put("schema", "ingest.v1");
            envelope.put("event_class", eventClassEnum.slug());
            envelope.put("tenant_id", key.tenantId());
            envelope.put("received_at", receivedAt);
            envelope.set("raw", raw);
            try {
                kafkaTemplate.send(
                        eventClassEnum.topic(), key.tenantId(),
                        objectMapper.writeValueAsString(envelope));
                published++;
            } catch (Exception ex) {
                log.error("Failed to publish ingest event tenant={} class={}",
                        key.tenantId(), eventClassEnum.slug(), ex);
                return error(HttpStatus.SERVICE_UNAVAILABLE,
                        "Failed to enqueue events");
            }
        }
        return ResponseEntity.accepted().body(java.util.Map.of(
                "accepted", published,
                "event_class", eventClassEnum.slug(),
                "topic", eventClassEnum.topic()));
    }

    private List<JsonNode> extractRecords(String body) {
        String trimmed = body.strip();
        if (trimmed.startsWith("[")) {
            try {
                JsonNode array = objectMapper.readTree(trimmed);
                if (!array.isArray()) {
                    throw new IllegalArgumentException("JSON body must be an array");
                }
                return toList(array);
            } catch (com.fasterxml.jackson.core.JsonProcessingException ex) {
                throw new IllegalArgumentException("Malformed JSON body", ex);
            }
        }
        if (trimmed.startsWith("{")) {
            try {
                JsonNode node = objectMapper.readTree(trimmed);
                JsonNode events = node.get("events");
                if (events != null && events.isArray()) {
                    return toList(events);
                }
                List<JsonNode> single = new ArrayList<>();
                single.add(node);
                return single;
            } catch (com.fasterxml.jackson.core.JsonProcessingException ex) {
                // Not JSON — fall through to line mode.
            }
        }
        // Line mode: each non-empty line is one raw string record.
        List<JsonNode> lines = new ArrayList<>();
        for (String line : trimmed.split("\\R")) {
            String stripped = line.strip();
            if (!stripped.isEmpty()) {
                lines.add(objectMapper.getNodeFactory().textNode(stripped));
            }
        }
        return lines;
    }

    private List<JsonNode> toList(JsonNode array) {
        List<JsonNode> records = new ArrayList<>();
        array.forEach(records::add);
        return records;
    }

    // -- key management (JWT auth, tenant-scoped) ---------------------------

    public record CreateKeyRequest(String name, Integer rateLimitRpm) {
    }

    @GetMapping("/keys")
    public ResponseEntity<?> listKeys() {
        List<TenantApiKey> keys = apiKeys.listForCurrentTenant();
        return ResponseEntity.ok(keys.stream()
                .map(k -> java.util.Map.of(
                        "id", k.getId(),
                        "name", k.getName(),
                        "keyPrefix", k.getKeyPrefix(),
                        "tenantId", k.getTenantId(),
                        "rateLimitRpm", k.getRateLimitRpm() == null
                                ? -1 : k.getRateLimitRpm(),
                        "createdAt", k.getCreatedAt().toString(),
                        "lastUsedAt", k.getLastUsedAt() == null
                                ? "" : k.getLastUsedAt().toString(),
                        "revoked", !k.isActive()))
                .toList());
    }

    @PostMapping("/keys")
    public ResponseEntity<?> createKey(@RequestBody CreateKeyRequest request) {
        try {
            ApiKeyService.IssuedKey issued = apiKeys.create(
                    request == null ? null : request.name(),
                    request == null ? null : request.rateLimitRpm());
            TenantApiKey key = issued.key();
            return ResponseEntity.status(HttpStatus.CREATED).body(java.util.Map.of(
                    "id", key.getId(),
                    "name", key.getName(),
                    "key", issued.plaintext(),
                    "keyPrefix", key.getKeyPrefix(),
                    "tenantId", key.getTenantId(),
                    "rateLimitRpm", key.getRateLimitRpm() == null
                            ? -1 : key.getRateLimitRpm(),
                    "createdAt", key.getCreatedAt().toString()));
        } catch (IllegalArgumentException ex) {
            return error(HttpStatus.BAD_REQUEST, ex.getMessage());
        }
    }

    @DeleteMapping("/keys/{id}")
    public ResponseEntity<?> revokeKey(@PathVariable long id) {
        try {
            TenantApiKey key = apiKeys.revoke(id);
            return ResponseEntity.ok(java.util.Map.of(
                    "id", key.getId(), "revoked", true));
        } catch (ApiKeyService.KeyNotFoundException ex) {
            return error(HttpStatus.NOT_FOUND, ex.getMessage());
        }
    }

    private static ResponseEntity<ApiError> error(HttpStatus status, String message) {
        return ResponseEntity.status(status)
                .body(ApiError.of(status.value(), status.getReasonPhrase(),
                        message, "/api/ingest"));
    }
}
