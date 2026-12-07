# Incident reporting

The investigation graph creates a report only after the response decision is
resolved: approved actions are recorded in simulated mode, while rejected
actions are recorded as not executed. The deterministic `generate_report` node
builds and validates the report directly from the completed graph state. It
does not ask an LLM to write new factual claims. Missing source fields are
listed in `dataGaps`; timeline events are included only when a timezone-aware
timestamp exists in state.

The AI service sends the report to `POST /api/reports` with its service token.
The backend accepts reports only for `ACTIONED` or `INVESTIGATING` incidents
(the latter is the rejected-action path), stores a single updatable report per
incident, and serves the list, detail, and PDF endpoints:

- `GET /api/reports`
- `GET /api/reports/{id}`
- `GET /api/reports/{id}/pdf`

The PDF is generated with OpenPDF and contains the incident header and severity
badge, summary, MITRE mapping, timestamped timeline table, actions, prioritized
recommendations, lessons learned, and data gaps.

The report viewer in the React Reports section displays the stored report and
downloads the backend-generated PDF. Report persistence is idempotent by
incident, and a checkpoint retry resumes a failed report save without executing
the response action a second time.

## Example report

```json
{
  "executiveSummary": "Incident INC-0042 — severity HIGH — reached status ACTIONED. Repeated failed SSH logins indicate a password-guessing attempt.",
  "timeline": [
    {
      "timestamp": "2026-12-06T11:03:00+00:00",
      "event": "Brute Force alert alert-1 from 8.8.8.8"
    },
    {
      "timestamp": "2026-12-06T11:59:00+00:00",
      "event": "Response action decision: APPROVED (BLOCK_IP)"
    },
    {
      "timestamp": "2026-12-06T12:00:00+00:00",
      "event": "Simulated action recorded"
    }
  ],
  "affectedAssets": ["8.8.8.8", "10.0.0.10"],
  "attackDescription": "Repeated failed SSH logins indicate a password-guessing attempt.",
  "mitreMapping": {
    "techniqueId": "T1110",
    "tactic": "Credential Access",
    "rationale": "Repeated authentication failures match the retrieved candidate."
  },
  "actionsTaken": [
    "BLOCK_IP was recorded in SIMULATED mode for 8.8.8.8."
  ],
  "recommendations": [
    {
      "priority": "HIGH",
      "recommendation": "Verify the simulated action record before any production enforcement.",
      "rationale": "The graph state records the action mode as SIMULATED."
    }
  ],
  "lessonsLearned": [
    "Improve telemetry collection for the missing fields listed in this report."
  ],
  "dataGaps": ["No related logs are present in the graph state."]
}
```
