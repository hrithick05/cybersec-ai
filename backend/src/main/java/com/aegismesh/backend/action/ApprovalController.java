package com.aegismesh.backend.action;

import com.aegismesh.backend.action.dto.ActionResponse;
import com.aegismesh.backend.action.dto.DecisionRequest;
import com.aegismesh.backend.alert.dto.ApiError;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/approvals")
public class ApprovalController {

    private final ActionService actionService;
    private final ActionDecisionDispatcher decisionDispatcher;

    public ApprovalController(
            ActionService actionService,
            ActionDecisionDispatcher decisionDispatcher
    ) {
        this.actionService = actionService;
        this.decisionDispatcher = decisionDispatcher;
    }

    @GetMapping
    public ResponseEntity<?> list(
            @RequestParam(defaultValue = "PENDING") String status,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "100") int size
    ) {
        if (page < 0 || size < 1 || size > 200) {
            return ResponseEntity.badRequest().body(
                    ApiError.of(400, "Bad Request", "Invalid page or size", "/api/approvals"));
        }
        try {
            Page<ActionResponse> result = actionService.search(status,
                            PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "createdAt")))
                    .map(ActionResponse::from);
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(
                    ApiError.of(400, "Bad Request", ex.getMessage(), "/api/approvals"));
        }
    }

    @PostMapping("/{id}/decision")
    public ResponseEntity<?> decide(
            @PathVariable Long id,
            @Valid @RequestBody DecisionRequest request
    ) {
        ActionStatus decision;
        try {
            decision = ActionStatus.valueOf(request.decision().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(ApiError.of(
                    400, "Bad Request", "decision must be APPROVED or REJECTED",
                    "/api/approvals/" + id + "/decision"));
        }
        if (decision != ActionStatus.APPROVED && decision != ActionStatus.REJECTED) {
            return ResponseEntity.badRequest().body(ApiError.of(
                    400, "Bad Request", "decision must be APPROVED or REJECTED",
                    "/api/approvals/" + id + "/decision"));
        }
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String actor = authentication == null ? "unknown" : authentication.getName();
        ActionService.DecisionOutcome outcome;
        try {
            outcome = actionService.decide(id, decision, request.comment(), actor);
        } catch (ActionService.ActionNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ApiError.of(
                    404, "Not Found", ex.getMessage(), "/api/approvals/" + id));
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(ApiError.of(
                    409, "Conflict", ex.getMessage(), "/api/approvals/" + id + "/decision"));
        }
        try {
            decisionDispatcher.dispatch(outcome.action());
        } catch (RuntimeException ex) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(ApiError.of(
                    503, "Service Unavailable",
                    "Decision was recorded but agent resumption failed; retry the same decision",
                    "/api/approvals/" + id + "/decision"));
        }
        return ResponseEntity.ok(ActionResponse.from(outcome.action()));
    }
}
