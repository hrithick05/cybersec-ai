package com.aegismesh.backend.evaluation;

import com.aegismesh.backend.alert.Alert;
import com.aegismesh.backend.alert.AlertRepository;
import com.aegismesh.backend.incident.Incident;
import com.aegismesh.backend.incident.IncidentRepository;
import com.aegismesh.backend.report.IncidentReport;
import com.aegismesh.backend.report.IncidentReportRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Read-only view over external-validation replay runs produced by
 * {@code scripts/build_eval_set.py} / {@code compare_external.py}, plus an
 * ADMIN-only cleanup that removes eval-prefixed alerts, their incidents and
 * the Redis keys derived from them. Ground truth lives only here and in the
 * run files — never in alerts, incidents, agents or the detector path.
 */
@Service
public class EvaluationService {

    private static final Logger log = LoggerFactory.getLogger(EvaluationService.class);
    private static final String EVAL_PREFIX = "eval-";

    private final Path runsDir;
    private final ObjectMapper objectMapper;
    private final AlertRepository alertRepository;
    private final IncidentRepository incidentRepository;
    private final IncidentReportRepository reportRepository;
    private final StringRedisTemplate redis;

    public EvaluationService(
            @Value("${aegismesh.evaluation.dir:}") String configuredDir,
            ObjectMapper objectMapper,
            AlertRepository alertRepository,
            IncidentRepository incidentRepository,
            IncidentReportRepository reportRepository,
            StringRedisTemplate redis
    ) {
        this.runsDir = resolveRunsDir(configuredDir);
        this.objectMapper = objectMapper;
        this.alertRepository = alertRepository;
        this.incidentRepository = incidentRepository;
        this.reportRepository = reportRepository;
        this.redis = redis;
    }

    private static Path resolveRunsDir(String configured) {
        if (configured != null && !configured.isBlank()) {
            return Path.of(configured).toAbsolutePath().normalize();
        }
        // backend working directory is <repo>/backend
        return Path.of("..").resolve("results")
                .resolve("external_run").toAbsolutePath().normalize();
    }

    public Path runsDir() {
        return runsDir;
    }

    private static boolean validRunId(String runId) {
        return runId != null && runId.matches("[A-Za-z0-9._-]{1,128}");
    }

    private Path runDir(String runId) {
        if (!validRunId(runId)) {
            return null;
        }
        Path dir = runsDir.resolve(runId).normalize();
        if (!dir.startsWith(runsDir) || !Files.isDirectory(dir)) {
            return null;
        }
        return dir;
    }

    private JsonNode readJson(Path path) {
        try {
            if (!Files.isRegularFile(path)) {
                return null;
            }
            return objectMapper.readTree(Files.readString(path, StandardCharsets.UTF_8));
        } catch (IOException ex) {
            log.warn("Could not read evaluation file {}: {}", path, ex.toString());
            return null;
        }
    }

    private String readText(Path path) {
        try {
            if (!Files.isRegularFile(path)) {
                return null;
            }
            return Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            log.warn("Could not read evaluation file {}: {}", path, ex.toString());
            return null;
        }
    }

    /** Summaries for every run directory that contains a manifest. */
    public List<Map<String, Object>> listRuns() {
        List<Map<String, Object>> runs = new ArrayList<>();
        if (!Files.isDirectory(runsDir)) {
            return runs;
        }
        try (var stream = Files.list(runsDir)) {
            for (Path dir : stream.filter(Files::isDirectory).sorted().toList()) {
                JsonNode manifest = readJson(dir.resolve("manifest.json"));
                if (manifest == null || !manifest.has("run_id")) {
                    continue;
                }
                Map<String, Object> summary = new LinkedHashMap<>();
                summary.put("run_id", manifest.get("run_id").asText());
                summary.put("mode", textOrNull(manifest.get("mode")));
                summary.put("mode_note", textOrNull(manifest.get("mode_note")));
                summary.put("sampling_note", textOrNull(manifest.get("sampling_note")));
                JsonNode totals = manifest.get("totals");
                summary.put("totals", totals == null ? Map.of() : objectMapper.convertValue(totals, Map.class));
                JsonNode status = readJson(dir.resolve("status.json"));
                summary.put("status", status == null ? Map.of() : objectMapper.convertValue(status, Map.class));
                JsonNode smokeStatus = readJson(dir.resolve("smoke").resolve("status.json"));
                summary.put("smoke_status", smokeStatus == null ? Map.of() : objectMapper.convertValue(smokeStatus, Map.class));
                JsonNode comparison = findComparison(dir);
                if (comparison != null && comparison.has("gate")) {
                    summary.put("gate_result", textOrNull(comparison.get("gate").get("result")));
                    summary.put("has_comparison", true);
                } else {
                    summary.put("has_comparison", false);
                }
                runs.add(summary);
            }
        } catch (IOException ex) {
            log.warn("Could not list evaluation runs in {}: {}", runsDir, ex.toString());
        }
        return runs;
    }

    private JsonNode findComparison(Path runDir) {
        JsonNode root = readJson(runDir.resolve("comparison.json"));
        if (root != null) {
            return root;
        }
        return readJson(runDir.resolve("smoke").resolve("comparison.json"));
    }

    /**
     * Full run detail: manifest, replay status, smoke status and the
     * comparison report (when compare_external.py has run). Event rows get
     * live alert/incident links injected from the database.
     */
    public Map<String, Object> getRun(String runId) {
        Path dir = runDir(runId);
        if (dir == null) {
            return null;
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("run_id", runId);
        detail.put("manifest", readJson(dir.resolve("manifest.json")));
        detail.put("status", readJson(dir.resolve("status.json")));
        detail.put("smoke_status", readJson(dir.resolve("smoke").resolve("status.json")));
        detail.put("smoke_manifest_csv", readText(dir.resolve("smoke").resolve("manifest.csv")));
        JsonNode comparison = readJson(dir.resolve("comparison.json"));
        boolean smoke = false;
        if (comparison == null) {
            comparison = readJson(dir.resolve("smoke").resolve("comparison.json"));
            smoke = comparison != null;
        }
        detail.put("smoke", smoke);
        if (comparison != null) {
            enrichEventLinks(comparison, "eval-" + runId + "%");
            detail.put("comparison", comparison);
        } else {
            detail.put("comparison", null);
        }
        return detail;
    }

    /** Inject incident ids into comparison.events[].alert_link from the DB. */
    private void enrichEventLinks(JsonNode comparison, String likePrefix) {
        JsonNode events = comparison.get("events");
        if (events == null || !events.isArray()) {
            return;
        }
        Map<String, Long> eventToIncident = new HashMap<>();
        try {
            for (Object[] row : incidentRepository.findEventIdIncidentIdPairs(likePrefix)) {
                eventToIncident.putIfAbsent(String.valueOf(row[0]), (Long) row[1]);
            }
        } catch (RuntimeException ex) {
            log.warn("Incident link enrichment failed: {}", ex.toString());
            return;
        }
        if (eventToIncident.isEmpty()) {
            return;
        }
        for (JsonNode node : events) {
            JsonNode link = node.get("alert_link");
            if (link == null || !link.isObject()) {
                continue;
            }
            String eventId = node.path("event_id").asText("");
            Long incidentId = eventToIncident.get(eventId);
            if (incidentId != null && link instanceof ObjectNode objectLink) {
                objectLink.put("incident_id", incidentId);
            }
        }
    }

    /**
     * ADMIN-only: delete every alert whose eventId starts with
     * {@code eval-<runId>}, unlink/remove the incidents that contained only
     * eval alerts, delete their reports, and remove the Redis keys derived
     * from the eval source IPs. Non-eval data is never touched.
     */
    @Transactional
    public Map<String, Object> clearRun(String runId) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (!validRunId(runId)) {
            result.put("error", "invalid run id");
            return result;
        }
        String eventPrefix = EVAL_PREFIX + runId;
        String likePrefix = eventPrefix + "%";

        List<Alert> evalAlerts = alertRepository.findByEventIdStartingWith(eventPrefix);
        Set<Long> evalAlertIds = new HashSet<>();
        Set<String> srcIps = new HashSet<>();
        Set<String> dedupPairs = new HashSet<>(); // srcIp + "" + attackType
        for (Alert alert : evalAlerts) {
            evalAlertIds.add(alert.getId());
            if (alert.getSrcIp() != null) {
                srcIps.add(alert.getSrcIp());
            }
            if (alert.getSrcIp() != null && alert.getAttackType() != null) {
                dedupPairs.add(alert.getSrcIp() + "\u0000" + alert.getAttackType());
            }
        }

        List<Incident> incidents = incidentRepository.findByAlertEventIdLike(likePrefix);
        List<Incident> incidentsToDelete = new ArrayList<>();
        List<Long> keptIncidentIds = new ArrayList<>();
        for (Incident incident : incidents) {
            boolean allEval = incident.getAlerts().stream()
                    .allMatch(alert -> evalAlertIds.contains(alert.getId()));
            if (allEval) {
                // JPA removes the incident's join-table rows on delete.
                incidentsToDelete.add(incident);
            } else {
                incident.getAlerts().removeIf(alert -> evalAlertIds.contains(alert.getId()));
                incidentRepository.save(incident);
                keptIncidentIds.add(incident.getId());
            }
        }

        List<Long> deletedIncidentIds = incidentsToDelete.stream()
                .map(Incident::getId).toList();
        int reportsDeleted = 0;
        if (!deletedIncidentIds.isEmpty()) {
            List<IncidentReport> reports =
                    reportRepository.findByIncident_IdIn(deletedIncidentIds);
            reportRepository.deleteAll(reports);
            reportsDeleted = reports.size();
            incidentRepository.deleteAll(incidentsToDelete);
        }

        alertRepository.deleteAll(evalAlerts);

        int redisDeleted = clearRedisState(srcIps, dedupPairs, deletedIncidentIds);

        result.put("run_id", runId);
        result.put("alerts_deleted", evalAlerts.size());
        result.put("incidents_deleted", deletedIncidentIds.size());
        result.put("incidents_kept_partial", keptIncidentIds.size());
        result.put("incident_reports_deleted", reportsDeleted);
        result.put("redis_keys_deleted", redisDeleted);
        log.info("Cleared evaluation run {}: {}", runId, result);
        return result;
    }

    private int clearRedisState(
            Set<String> srcIps, Set<String> dedupPairs, List<Long> deletedIncidentIds
    ) {
        int deleted = 0;
        Set<Long> deletedIds = new HashSet<>(deletedIncidentIds);
        for (String ip : srcIps) {
            deleted += deleteIfPresent("aegismesh:ip:" + digest(ip) + ":events");
            deleted += deleteIfPresent("aegismesh:ip:" + digest(ip) + ":last_seen");
            String openKey = "aegismesh:incident:open:" + digest(ip);
            try {
                String openValue = redis.opsForValue().get(openKey);
                if (openValue != null) {
                    try {
                        if (deletedIds.contains(Long.valueOf(openValue))) {
                            deleted += deleteIfPresent(openKey);
                        }
                    } catch (NumberFormatException ignored) {
                        // leave non-numeric values untouched
                    }
                }
            } catch (RuntimeException ex) {
                log.warn("Redis read failed for key {}: {}", openKey, ex.toString());
            }
        }
        for (String pair : dedupPairs) {
            deleted += deleteIfPresent("aegismesh:alert:dedup:" + digest(pair));
        }
        return deleted;
    }

    private int deleteIfPresent(String key) {
        try {
            Boolean removed = redis.delete(key);
            return Boolean.TRUE.equals(removed) ? 1 : 0;
        } catch (RuntimeException ex) {
            log.warn("Redis delete failed for key {}: {}", key, ex.toString());
            return 0;
        }
    }

    private static String digest(String value) {
        try {
            return java.util.HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256")
                            .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }

    private static String textOrNull(JsonNode node) {
        return node == null || node.isNull() ? null : node.asText();
    }
}
