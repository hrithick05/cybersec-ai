package com.aegismesh.backend.evaluation;

import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * JWT-protected, read-only access to external-validation replay runs.
 * Ground truth (manifest labels, comparison metrics) is served only here —
 * alerts, incidents, agents and the detector never see it.
 */
@RestController
@RequestMapping("/api/evaluation")
public class EvaluationController {

    private final EvaluationService evaluationService;

    public EvaluationController(EvaluationService evaluationService) {
        this.evaluationService = evaluationService;
    }

    @GetMapping("/runs")
    public ResponseEntity<List<Map<String, Object>>> listRuns() {
        return ResponseEntity.ok(evaluationService.listRuns());
    }

    @GetMapping("/runs/{runId}")
    public ResponseEntity<?> getRun(@PathVariable String runId) {
        Map<String, Object> detail = evaluationService.getRun(runId);
        if (detail == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("error", "evaluation run not found"));
        }
        return ResponseEntity.ok(detail);
    }

    @PostMapping("/runs/{runId}/clear")
    public ResponseEntity<?> clearRun(@PathVariable String runId) {
        Map<String, Object> result = evaluationService.clearRun(runId);
        if (result.containsKey("error")) {
            return ResponseEntity.badRequest().body(result);
        }
        return ResponseEntity.ok(result);
    }
}
