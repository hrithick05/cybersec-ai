package com.aegismesh.backend.action;

import com.aegismesh.backend.action.dto.ActionResponse;
import com.aegismesh.backend.action.dto.CreateActionRequest;
import com.aegismesh.backend.action.dto.DecisionRequest;
import com.aegismesh.backend.alert.dto.ApiError;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/actions")
public class ActionController {

    private static final int MAX_PAGE_SIZE = 200;

    private final ActionService actionService;
    private final ActionDecisionDispatcher decisionDispatcher;

    public ActionController(
            ActionService actionService,
            ActionDecisionDispatcher decisionDispatcher
    ) {
        this.actionService = actionService;
        this.decisionDispatcher = decisionDispatcher;
    }

    @GetMapping
    public ResponseEntity<?> list(
            @RequestParam(required = false) String status,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size
    ) {
        if (page < 0 || size < 1 || size > MAX_PAGE_SIZE) {
            return badRequest("page must be >= 0 and size between 1 and " + MAX_PAGE_SIZE);
        }
        try {
            Page<Action> result = actionService.search(
                    status,
                    PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "createdAt")));
            return ResponseEntity.ok(result.map(ActionResponse::from));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @GetMapping("/summary")
    public ResponseEntity<?> summary() {
        return ResponseEntity.ok(actionService.summary());
    }

    @GetMapping("/history")
    public ResponseEntity<List<ActionResponse>> history(
            @RequestParam(defaultValue = "50") int limit
    ) {
        int bounded = Math.min(Math.max(limit, 1), MAX_PAGE_SIZE);
        return ResponseEntity.ok(actionService.decidedSince(
                        java.time.Instant.now().minusSeconds(7L * 24 * 3600))
                .stream().limit(bounded).map(ActionResponse::from).toList());
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable Long id) {
        return actionService.findById(id)
                .<ResponseEntity<?>>map(a -> ResponseEntity.ok(ActionResponse.from(a)))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(ApiError.of(404, "Not Found", "Action not found: " + id,
                                "/api/actions/" + id)));
    }

    @PostMapping
    public ResponseEntity<?> propose(@Valid @RequestBody CreateActionRequest request) {
        ActionType type;
        try {
            type = ActionType.valueOf(request.actionType().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return badRequest("Unknown actionType: " + request.actionType());
        }
        try {
            Action action = actionService.propose(
                    type, request.target(), request.tier(), request.blastRadius(),
                    request.reason(), request.criticVerdict(), request.incidentId());
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(ActionResponse.from(action));
        } catch (ActionService.IncidentNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(), "/api/actions"));
        }
    }

    @PatchMapping("/{id}/decision")
    public ResponseEntity<?> decide(
            @PathVariable Long id,
            @Valid @RequestBody DecisionRequest request
    ) {
        ActionStatus decision;
        try {
            decision = ActionStatus.valueOf(request.decision().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return badRequest("decision must be APPROVED or REJECTED");
        }
        if (decision != ActionStatus.APPROVED && decision != ActionStatus.REJECTED) {
            return badRequest("decision must be APPROVED or REJECTED");
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String decidedBy = auth != null ? auth.getName() : "unknown";
        ActionService.DecisionOutcome outcome;
        try {
            outcome = actionService.decide(id, decision, request.comment(), decidedBy);
        } catch (ActionService.ActionNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(),
                            "/api/actions/" + id + "/decision"));
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiError.of(409, "Conflict", ex.getMessage(),
                            "/api/actions/" + id + "/decision"));
        }
        try {
            decisionDispatcher.dispatch(outcome.action());
        } catch (RuntimeException ex) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(ApiError.of(503, "Service Unavailable",
                            "Decision was recorded but agent resumption failed; retry the same decision",
                            "/api/actions/" + id + "/decision"));
        }
        return ResponseEntity.ok(ActionResponse.from(outcome.action()));
    }

    private static ResponseEntity<ApiError> badRequest(String message) {
        return ResponseEntity.badRequest()
                .body(ApiError.of(400, "Bad Request", message, ""));
    }
}
