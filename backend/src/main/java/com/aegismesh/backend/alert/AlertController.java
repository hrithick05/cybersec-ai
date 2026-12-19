package com.aegismesh.backend.alert;

import com.aegismesh.backend.alert.dto.AlertResponse;
import com.aegismesh.backend.alert.dto.ApiError;
import com.aegismesh.backend.alert.dto.StatusUpdateRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private static final int MAX_PAGE_SIZE = 200;

    private static final java.util.Set<String> SORTABLE_FIELDS = java.util.Set.of(
            "id", "alertId", "eventId", "alertTimestamp", "srcIp", "dstIp",
            "attackType", "confidence", "modelVersion", "severity", "status",
            "createdAt");

    private final AlertService alertService;

    public AlertController(AlertService alertService) {
        this.alertService = alertService;
    }

    @GetMapping
    public ResponseEntity<?> list(
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String attackType,
            @RequestParam(required = false) String srcIp,
            @RequestParam(required = false) String eventIdPrefix,
            @RequestParam(required = false) String origin,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(defaultValue = "createdAt,desc") String sort
    ) {
        if (page < 0 || size < 1 || size > MAX_PAGE_SIZE) {
            return badRequest("page must be >= 0 and size between 1 and " + MAX_PAGE_SIZE);
        }
        try {
            Sort sorting = parseSort(sort);
            Page<Alert> result = alertService.search(
                    status, severity, attackType, srcIp, eventIdPrefix, origin,
                    PageRequest.of(page, size, sorting));
            return ResponseEntity.ok(result.map(AlertResponse::from));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable Long id) {
        return alertService.findById(id)
                .<ResponseEntity<?>>map(alert -> ResponseEntity.ok(AlertResponse.from(alert)))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(ApiError.of(404, "Not Found", "Alert not found: " + id,
                                "/api/alerts/" + id)));
    }

    @GetMapping("/summary")
    public ResponseEntity<?> summary() {
        return ResponseEntity.ok(alertService.summary());
    }

    @GetMapping("/recent")
    public ResponseEntity<List<AlertResponse>> recent(
            @RequestParam(defaultValue = "20") int limit
    ) {
        int bounded = Math.min(Math.max(limit, 1), MAX_PAGE_SIZE);
        return ResponseEntity.ok(
                alertService.recent(bounded).stream().map(AlertResponse::from).toList());
    }

    @PatchMapping("/{id}/status")
    public ResponseEntity<?> updateStatus(
            @PathVariable Long id,
            @Valid @RequestBody StatusUpdateRequest request
    ) {
        AlertStatus status;
        try {
            status = AlertStatus.valueOf(request.status().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return badRequest("Unknown status: " + request.status());
        }
        try {
            return ResponseEntity.ok(
                    AlertResponse.from(alertService.updateStatus(id, status)));
        } catch (AlertService.AlertNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(),
                            "/api/alerts/" + id + "/status"));
        }
    }

    private static ResponseEntity<ApiError> badRequest(String message) {
        return ResponseEntity.badRequest()
                .body(ApiError.of(400, "Bad Request", message, ""));
    }

    private static Sort parseSort(String sort) {
        String[] parts = sort.split(",");
        if (parts.length == 0 || parts[0].isBlank()) {
            throw new IllegalArgumentException("sort must be '<field>[,<dir>]'");
        }
        String field = parts[0].trim();
        if (!SORTABLE_FIELDS.contains(field)) {
            throw new IllegalArgumentException("Unsupported sort field: " + field);
        }
        Sort.Direction direction = parts.length > 1
                && parts[1].trim().equalsIgnoreCase("asc")
                ? Sort.Direction.ASC : Sort.Direction.DESC;
        return Sort.by(direction, field);
    }
}
