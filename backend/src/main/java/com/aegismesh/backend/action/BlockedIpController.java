package com.aegismesh.backend.action;

import com.aegismesh.backend.action.dto.BlockedIpResponse;
import com.aegismesh.backend.action.dto.SimulatedBlockRequest;
import com.aegismesh.backend.action.dto.AdapterExecutionRequest;
import com.aegismesh.backend.alert.dto.ApiError;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/blocked-ips")
public class BlockedIpController {

    private final BlockedIpService blockedIpService;

    public BlockedIpController(BlockedIpService blockedIpService) {
        this.blockedIpService = blockedIpService;
    }

    @GetMapping
    public List<BlockedIpResponse> list(@RequestParam(defaultValue = "100") int limit) {
        return blockedIpService.list(limit);
    }

    @PostMapping("/simulated")
    public ResponseEntity<?> recordSimulatedBlock(
            @Valid @RequestBody SimulatedBlockRequest request
    ) {
        try {
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(blockedIpService.recordSimulatedBlock(request.actionId()));
        } catch (ActionService.ActionNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ApiError.of(
                    404, "Not Found", ex.getMessage(), "/api/blocked-ips/simulated"));
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(ApiError.of(
                    409, "Conflict", ex.getMessage(), "/api/blocked-ips/simulated"));
        }
    }

    @PostMapping("/dry-run")
    public ResponseEntity<?> recordDryRun(
            @Valid @RequestBody AdapterExecutionRequest request
    ) {
        try {
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(blockedIpService.recordDryRun(request));
        } catch (ActionService.ActionNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ApiError.of(
                    404, "Not Found", ex.getMessage(), "/api/blocked-ips/dry-run"));
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(ApiError.of(
                    409, "Conflict", ex.getMessage(), "/api/blocked-ips/dry-run"));
        }
    }

    @PostMapping("/{actionId}/rollback")
    public ResponseEntity<?> rollback(
            @org.springframework.web.bind.annotation.PathVariable Long actionId
    ) {
        try {
            blockedIpService.rollbackSimulatedBlock(actionId);
            return ResponseEntity.ok(java.util.Map.of(
                    "actionId", actionId,
                    "status", "ROLLED_BACK",
                    "real", false));
        } catch (ActionService.ActionNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ApiError.of(
                    404, "Not Found", ex.getMessage(),
                    "/api/blocked-ips/" + actionId + "/rollback"));
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(ApiError.of(
                    409, "Conflict", ex.getMessage(),
                    "/api/blocked-ips/" + actionId + "/rollback"));
        }
    }
}
