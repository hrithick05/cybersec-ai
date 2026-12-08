package com.aegismesh.backend.report;

import com.aegismesh.backend.alert.dto.ApiError;
import com.aegismesh.backend.audit.AccessAuditService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class ReportController {

    private final ReportService reportService;
    private final ReportPdfService pdfService;
    private final AccessAuditService accessAudit;

    public ReportController(
            ReportService reportService,
            ReportPdfService pdfService,
            AccessAuditService accessAudit
    ) {
        this.reportService = reportService;
        this.pdfService = pdfService;
        this.accessAudit = accessAudit;
    }

    @GetMapping
    public List<ReportResponse> list() {
        return reportService.list();
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable long id) {
        var found = reportService.findById(id);
        found.ifPresent(r -> accessAudit.logRead("report", Long.toString(id)));
        return found
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> notFound(id));
    }

    @GetMapping("/{id}/pdf")
    public ResponseEntity<?> pdf(@PathVariable long id) {
        var report = reportService.findById(id);
        if (report.isEmpty()) {
            return notFound(id);
        }
        accessAudit.logRead("report_pdf", Long.toString(id));
        String filename = report.get().incidentPublicId().toLowerCase() + "-report.pdf";
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(filename).build().toString())
                .body(pdfService.render(report.get()));
    }

    @PostMapping
    public ResponseEntity<?> save(@Valid @RequestBody ReportRequest request) {
        try {
            return ResponseEntity.status(HttpStatus.CREATED).body(reportService.save(request));
        } catch (ReportService.IncidentNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(ApiError.of(404, "Not Found", ex.getMessage(), "/api/reports"));
        } catch (ReportService.IncidentNotResolvedException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiError.of(409, "Conflict", ex.getMessage(), "/api/reports"));
        }
    }

    private static ResponseEntity<ApiError> notFound(long id) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(ApiError.of(404, "Not Found", "Report not found: " + id,
                        "/api/reports/" + id));
    }
}
