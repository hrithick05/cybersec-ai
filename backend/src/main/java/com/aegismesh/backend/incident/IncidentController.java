package com.aegismesh.backend.incident;

import com.aegismesh.backend.alert.Severity;
import com.aegismesh.backend.alert.dto.ApiError;
import com.aegismesh.backend.audit.AccessAuditService;
import com.aegismesh.backend.alert.dto.AlertResponse;
import com.aegismesh.backend.incident.dto.AgentTraceRequest;
import com.aegismesh.backend.incident.dto.CreateIncidentRequest;
import com.aegismesh.backend.incident.dto.IncidentAnalysisRequest;
import com.aegismesh.backend.incident.dto.IncidentAnalysisPendingRequest;
import com.aegismesh.backend.incident.dto.IncidentResponse;
import com.aegismesh.backend.incident.dto.IncidentStatusUpdateRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.PutMapping;

@RestController
@RequestMapping("/api/incidents")
public class IncidentController {

    private static final int MAX_PAGE_SIZE = 200;

    private final IncidentService incidentService;
    private final InvestigationDispatcher investigationDispatcher;
    private final AccessAuditService accessAudit;
    private final BulkIncidentRetryService bulkRetryService;
    private final BulkRetryRateLimiter retryRateLimiter;

    public IncidentController(
            IncidentService incidentService,
            InvestigationDispatcher investigationDispatcher,
            AccessAuditService accessAudit,
            BulkIncidentRetryService bulkRetryService,
            BulkRetryRateLimiter retryRateLimiter
    ) {
        this.incidentService = incidentService;
        this.investigationDispatcher = investigationDispatcher;
        this.accessAudit = accessAudit;
        this.bulkRetryService = bulkRetryService;
        this.retryRateLimiter = retryRateLimiter;
    }

    @GetMapping
    public ResponseEntity<?> list(
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String severity,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size
    ) {
        if (page < 0 || size < 1 || size > MAX_PAGE_SIZE) {
            return badRequest("page must be >= 0 and size between 1 and " + MAX_PAGE_SIZE);
        }
        try {
            Page<Incident> result = incidentService.search(
                    status, severity,
                    PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "createdAt")));
            return ResponseEntity.ok(result.map(i -> IncidentResponse.from(i, false)));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @GetMapping("/summary")
    public ResponseEntity<?> summary() {
        return ResponseEntity.ok(incidentService.summary());
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable Long id) {
        var found = incidentService.findById(id);
        found.ifPresent(i -> accessAudit.logRead("incident", id.toString()));
        return found
                .<ResponseEntity<?>>map(i -> ResponseEntity.ok(IncidentResponse.from(i, true)))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(ApiError.of(404, "Not Found", "Incident not found: " + id,
                                "/api/incidents/" + id)));
    }

    @PutMapping("/{id}/analysis")
    public ResponseEntity<?> saveAnalysis(
            @PathVariable Long id,
            @Valid @RequestBody IncidentAnalysisRequest request
    ) {
        try {
            return ResponseEntity.ok(IncidentResponse.from(
                    incidentService.applyAnalysis(id, request), true));
        } catch (IncidentService.IncidentNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(),
                            "/api/incidents/" + id + "/analysis"));
        }
    }

    @PatchMapping("/{id}/agent-trace")
    public ResponseEntity<?> agentTrace(
            @PathVariable Long id,
            @Valid @RequestBody AgentTraceRequest request
    ) {
        try {
            return ResponseEntity.ok(IncidentResponse.from(
                    incidentService.updateAgentTrace(id, request.agentTrace()), true));
        } catch (IncidentService.IncidentNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(),
                            "/api/incidents/" + id + "/agent-trace"));
        }
    }

    @PatchMapping("/{id}/analysis-pending")
    public ResponseEntity<?> analysisPending(
            @PathVariable Long id,
            @Valid @RequestBody IncidentAnalysisPendingRequest request
    ) {
        try {
            return ResponseEntity.ok(IncidentResponse.from(
                    incidentService.updateAnalysisPending(
                            id, request.analysisPending(), request.analysisError()), true));
        } catch (IncidentService.IncidentNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(),
                            "/api/incidents/" + id + "/analysis-pending"));
        }
    }

    @PostMapping("/{id}/analysis/retry")
    public ResponseEntity<?> retryAnalysis(@PathVariable Long id) {
        Incident incident = incidentService.findById(id).orElse(null);
        if (incident == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", "Incident not found: " + id,
                            "/api/incidents/" + id + "/analysis/retry"));
        }
        boolean stuckInvestigation = incident.getStatus() == IncidentStatus.INVESTIGATING
                && !incident.isAnalysisPending()
                && (incident.getAnalysis() == null || incident.getAnalysis().isBlank());
        if (!stuckInvestigation
                && (incident.getStatus() != IncidentStatus.OPEN || !incident.isAnalysisPending())) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiError.of(409, "Conflict",
                            "Only pending OPEN incidents or INVESTIGATING incidents without saved analysis can be retried",
                            "/api/incidents/" + id + "/analysis/retry"));
        }
        if (stuckInvestigation) {
            incidentService.updateStatus(id, IncidentStatus.OPEN);
            incidentService.updateAnalysisPending(
                    id, true, "Previous investigation did not save analysis; retry requested");
            incident = incidentService.findById(id).orElseThrow();
        }
        long providerCooldown = retryRateLimiter.providerCooldownRemainingSeconds(
                incident.getAnalysisError(), incident.getUpdatedAt());
        if (providerCooldown > 0) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, Long.toString(providerCooldown))
                    .body(ApiError.of(429, "Too Many Requests",
                            "Provider rate-limit cooldown is active; retry after "
                                    + providerCooldown + " seconds",
                            "/api/incidents/" + id + "/analysis/retry"));
        }
        try {
            retryRateLimiter.reserveSingle();
            return ResponseEntity.ok(investigationDispatcher.retry(id));
        } catch (BulkRetryRateLimiter.BulkRetryRateLimitException ex) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, Long.toString(ex.retryAfterSeconds()))
                    .body(ApiError.of(429, "Too Many Requests", ex.getMessage(),
                            "/api/incidents/" + id + "/analysis/retry"));
        } catch (org.springframework.web.client.RestClientException ex) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(ApiError.of(503, "Service Unavailable",
                            "AI investigation retry could not be completed",
                            "/api/incidents/" + id + "/analysis/retry"));
        }
    }

    @PostMapping("/analysis/retry-pending")
    public ResponseEntity<?> retryPending(
            @RequestParam(defaultValue = "5") int limit
    ) {
        try {
            return ResponseEntity.accepted().body(bulkRetryService.queuePending(limit));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        } catch (BulkRetryRateLimiter.BulkRetryRateLimitException ex) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, Long.toString(ex.retryAfterSeconds()))
                    .body(ApiError.of(429, "Too Many Requests", ex.getMessage(),
                            "/api/incidents/analysis/retry-pending"));
        } catch (BulkIncidentRetryService.BulkRetryPublicationException ex) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(ApiError.of(
                            503,
                            "Service Unavailable",
                            ex.getMessage() + "; queued=" + ex.queued(),
                            "/api/incidents/analysis/retry-pending"));
        }
    }

    @GetMapping("/{id}/alerts")
    public ResponseEntity<?> alerts(@PathVariable Long id) {
        var found = incidentService.findById(id);
        found.ifPresent(i -> accessAudit.logRead("incident_alerts", id.toString()));
        return found
                .<ResponseEntity<?>>map(incident -> ResponseEntity.ok(
                        incident.getAlerts().stream().map(AlertResponse::from).toList()))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(ApiError.of(404, "Not Found", "Incident not found: " + id,
                                "/api/incidents/" + id + "/alerts")));
    }

    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody CreateIncidentRequest request) {
        Severity severity = null;
        if (request.severity() != null && !request.severity().isBlank()) {
            try {
                severity = Severity.valueOf(request.severity().toUpperCase());
            } catch (IllegalArgumentException ex) {
                return badRequest("Unknown severity: " + request.severity());
            }
        }
        try {
            Incident incident = incidentService.create(
                    request.title(), request.summary(), severity, request.alertIds());
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(IncidentResponse.from(incident, true));
        } catch (IncidentService.AlertNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(), "/api/incidents"));
        }
    }

    @PostMapping("/{id}/alerts/{alertId}")
    public ResponseEntity<?> linkAlert(@PathVariable Long id, @PathVariable Long alertId) {
        try {
            return ResponseEntity.ok(IncidentResponse.from(
                    incidentService.linkAlert(id, alertId), true));
        } catch (IncidentService.IncidentNotFoundException | IncidentService.AlertNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(),
                            "/api/incidents/" + id + "/alerts/" + alertId));
        }
    }

    @PatchMapping("/{id}/status")
    public ResponseEntity<?> updateStatus(
            @PathVariable Long id,
            @Valid @RequestBody IncidentStatusUpdateRequest request
    ) {
        IncidentStatus status;
        try {
            status = IncidentStatus.valueOf(request.status().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return badRequest("Unknown status: " + request.status());
        }
        try {
            return ResponseEntity.ok(IncidentResponse.from(
                    incidentService.updateStatus(id, status), true));
        } catch (IncidentService.IncidentNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(),
                            "/api/incidents/" + id + "/status"));
        }
    }

    private static ResponseEntity<ApiError> badRequest(String message) {
        return ResponseEntity.badRequest()
                .body(ApiError.of(400, "Bad Request", message, ""));
    }
}
