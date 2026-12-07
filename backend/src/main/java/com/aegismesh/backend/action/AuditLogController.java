package com.aegismesh.backend.action;

import com.aegismesh.backend.action.dto.AuditLogResponse;
import java.util.List;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/audit-logs")
public class AuditLogController {

    private final AuditLogRepository repository;

    public AuditLogController(AuditLogRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    public List<AuditLogResponse> list(@RequestParam(defaultValue = "100") int limit) {
        int bounded = Math.min(Math.max(limit, 1), 500);
        return repository.findAll(
                        PageRequest.of(0, bounded, Sort.by(Sort.Direction.DESC, "createdAt")))
                .stream()
                .map(AuditLogResponse::from)
                .toList();
    }
}
