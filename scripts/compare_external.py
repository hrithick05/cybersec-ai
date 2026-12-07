"""Compare a live CIC-IDS-2018 replay against ground truth.

Joins ``<run_dir>/eval_log.jsonl`` (written by the detector consumer's opt-in
``--eval-log`` flag, or by the in-process runner) with ``manifest.csv`` on
``event_id``, reconciles sent/scored/DLQ/alert counts, computes per-label /
per-family / per-file metrics at both frozen operating points, recall at
1%/5% FPR from raw scores, ROC/PR-AUC, calibration, score quantiles vs the
2017 reference, PSI drift, family-agreement and UNKNOWN_ANOMALY rates,
serving-parity vs an offline re-score, application latency/throughput, and
finally applies the pre-registered pass rule from
``docs/external_validation.md`` unchanged.

Writes ``<run_dir>/comparison.json`` (no absolute paths) and prints a
summary. Backend alert verification uses the JWT-protected API; pass
``--skip-backend`` for in-process mode.

Usage::

    PYTHONPATH=ai-service python scripts/compare_external.py \
        --run-dir results/external_run/<run_id> [--smoke] [--skip-backend]
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector import artifacts, train  # noqa: E402
from detector.drift import bin_proportions, psi_from_histograms  # noqa: E402
from detector.features import normalize_name  # noqa: E402
from detector.predict import Detector, MODEL_PATH, _DEST_WINDOW_KEYS  # noqa: E402
from detector.validation import validate_flow_event  # noqa: E402
from detector_service import DetectorService  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402
from streaming.schemas import NetworkEvent, event_to_detector_input  # noqa: E402

log = logging.getLogger("compare_external")
MODELS_DIR = ROOT / "models"
RESULTS_DIR = ROOT / "results"

GATE_RULE = (
    "PASS iff on attack files with >=500 eligible attack rows (excluding "
    "label-quality-risk attacks): mean recall@1%FPR >= 0.70, worst-file "
    "recall@1%FPR >= 0.50, benign FPR@high_precision <= 0.05 on every file"
)


def wilson_interval(successes: int, total: int, z: float = 1.959964) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1 + z * z / total
    centre = p + z * z / (2 * total)
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    return [float(max(0.0, (centre - margin) / denom)),
            float(min(1.0, (centre + margin) / denom))]


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


class BackendClient:
    """Minimal JWT client for the Spring backend (no deps)."""

    def __init__(self, base_url: str, username: str, password: str) -> None:
        self.base = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.token: str | None = None
        self.status_codes: dict[int, int] = {}

    def _request(self, method: str, path: str, body: Any = None) -> Any:
        url = self.base + path
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                self.status_codes[resp.status] = (
                    self.status_codes.get(resp.status, 0) + 1
                )
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            self.status_codes[exc.code] = self.status_codes.get(exc.code, 0) + 1
            raise

    def login(self) -> None:
        result = self._request(
            "POST", "/api/auth/login",
            {"username": self.username, "password": self.password},
        )
        self.token = result["token"]

    def alerts_by_event_prefix(self, prefix: str) -> dict[str, dict[str, Any]]:
        """All alerts whose event_id starts with prefix (paged)."""
        out: dict[str, dict[str, Any]] = {}
        page = 0
        while True:
            data = self._request(
                "GET",
                f"/api/alerts?eventIdPrefix={prefix}&page={page}&size=200"
                "&sort=createdAt,asc",
            )
            content = data.get("content", data if isinstance(data, list) else [])
            for alert in content:
                out[str(alert.get("eventId"))] = alert
            total_pages = data.get("totalPages") if isinstance(data, dict) else 0
            if not content or (total_pages is not None and page + 1 >= total_pages):
                break
            page += 1
        return out

    def incidents_all(self) -> list[dict[str, Any]]:
        """All incidents (paged at the API max of 200)."""
        out: list[dict[str, Any]] = []
        page = 0
        while True:
            data = self._request(
                "GET", f"/api/incidents?page={page}&size=200"
            )
            content = data.get("content", data if isinstance(data, list) else [])
            out.extend(content)
            total_pages = data.get("totalPages") if isinstance(data, dict) else 0
            if not content or (total_pages is not None and page + 1 >= total_pages):
                break
            page += 1
            if page > 100:
                break
        return out


def metrics_at_threshold(scores: np.ndarray, truth_attack: np.ndarray,
                         threshold: float) -> dict:
    predicted = scores >= threshold
    tp = int(np.sum(predicted & truth_attack))
    fp = int(np.sum(predicted & ~truth_attack))
    fn = int(np.sum(~predicted & truth_attack))
    tn = int(np.sum(~predicted & ~truth_attack))
    return {
        "threshold": float(threshold),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "recall": float(tp / max(1, tp + fn)),
        "precision": float(tp / max(1, tp + fp)),
        "fpr": float(fp / max(1, fp + tn)),
        "recall_wilson95": wilson_interval(tp, tp + fn),
    }


def recall_at_fpr_masked(scores: np.ndarray, attack_mask: np.ndarray,
                         benign_mask: np.ndarray, fpr: float) -> dict:
    """Threshold at <=fpr benign FPR, recall over attack_mask rows."""
    benign_scores = np.sort(np.asarray(scores[benign_mask], dtype=float))[::-1]
    if not len(benign_scores):
        return {"recall": None, "threshold": None}
    allowed = int(math.floor(fpr * len(benign_scores)))
    if allowed == 0:
        threshold = float(np.nextafter(benign_scores[0], np.inf))
    else:
        threshold = float(np.nextafter(
            benign_scores[allowed - 1], np.inf))
    predicted = scores >= threshold
    tp = int(np.sum(predicted & attack_mask))
    fn = int(np.sum(~predicted & attack_mask))
    fp = int(np.sum(predicted & benign_mask))
    return {
        "fpr_target": float(fpr),
        "threshold": float(threshold),
        "recall": float(tp / max(1, tp + fn)),
        "recall_wilson95": wilson_interval(tp, tp + fn),
        "recall_support": int(attack_mask.sum()),
        "achieved_fpr": float(fp / max(1, int(benign_mask.sum()))),
    }


def quantiles(values: np.ndarray) -> dict[str, Any]:
    if len(values) == 0:
        return {"n": 0}
    return {
        "n": int(len(values)),
        "p05": float(np.quantile(values, 0.05)),
        "p50": float(np.quantile(values, 0.50)),
        "p95": float(np.quantile(values, 0.95)),
        "mean": float(np.mean(values)),
    }


def score_reference_2017() -> dict[str, Any]:
    benign_scores, attack_scores = [], []
    for path in sorted((RESULTS_DIR / "outer_scores").glob("outer_scores_*.npz")):
        data = np.load(path)
        scores = data["scores"].astype(np.float64)
        attack = data["y_binary"] == 1
        attack_scores.append(scores[attack])
        benign_scores.append(scores[~attack])
    benign = np.concatenate(benign_scores)
    attack = np.concatenate(attack_scores)
    return {
        "source": "results/outer_scores/*.npz — 2017 leave-one-day-out "
                  "outer-day scores (deployed model, with window features)",
        "caveat": "same deployed artifact, but 2017 reference used real "
                  "per-source history; this run is no-history mode",
        "benign": quantiles(benign),
        "attack": quantiles(attack),
    }


def drift_psi_for_rows(
    transformed_rows: np.ndarray, selected_names: list[str]
) -> dict[str, Any]:
    reference = json.loads(
        (MODELS_DIR / "drift_reference.json").read_text(encoding="utf-8")
    )
    feature_edges = reference.get("feature_edges") or {}
    expected = reference.get("expected_feature_proportions") or {}
    per_feature: dict[str, float] = {}
    missing_reference: list[str] = []
    for index, name in enumerate(selected_names):
        if name not in feature_edges or name not in expected:
            missing_reference.append(name)
            continue
        actual = bin_proportions(
            transformed_rows[:, index],
            np.asarray(feature_edges[name], dtype=float),
        )
        per_feature[name] = psi_from_histograms(expected[name], actual)
    critical = 0.25
    over = {k: v for k, v in per_feature.items() if v > critical}
    return {
        "per_feature": per_feature,
        "n_features_with_reference": len(per_feature),
        "n_selected_features": len(selected_names),
        "missing_reference": missing_reference,
        "critical_psi": critical,
        "n_over_critical": len(over),
        "over_critical": over,
    }


def offline_transformed_features(
    detector: Detector, events: list[dict[str, Any]]
) -> tuple[np.ndarray, list[str], list[dict[str, Any]]]:
    """Recompute the preprocessor-transformed rows with the SAME code path
    as serving (_predict_validated: validate -> window features ->
    _build_row -> preprocessor.transform)."""
    bundle = detector.bundle
    assert bundle is not None
    input_names = [
        name for name in bundle.get("feature_names", [])
        if not (
            normalize_name(name).startswith(("window", "ratio"))
            or normalize_name(name) in _DEST_WINDOW_KEYS
        )
    ]
    rows = []
    kept_events = []
    for payload in events:
        detector_input = event_to_detector_input(
            NetworkEvent.model_validate(payload)
        )
        validation = validate_flow_event(
            detector_input, feature_names=input_names
        )
        if not validation.ok:
            continue
        merged = dict(detector_input)
        merged.update(validation.features)
        normalized = {
            normalize_name(name): value
            for name, value in merged.items()
            if value is not None
        }
        window = detector._window_features(normalized)
        if isinstance(window, dict) and "available" in window:
            continue
        if isinstance(window, dict):
            normalized.update(window)
        built = detector._build_row(normalized)
        if isinstance(built, dict):
            continue
        row_values, _coverage = built
        rows.append(row_values)
        kept_events.append(payload)
    if not rows:
        return np.zeros((0, 0), dtype=np.float32), [], kept_events
    transformed = bundle["preprocessor"].transform(
        np.asarray(rows, dtype=np.float32)
    )
    selected = list(
        getattr(bundle["preprocessor"], "feature_names_",
                bundle["feature_names"])
    )
    return transformed, selected, kept_events


def parity_check(
    events: list[dict[str, Any]], eval_rows: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Re-score every event with a fresh offline Detector; compare decisions
    and probabilities against the live eval log."""
    detector = DetectorService()
    compared = 0
    decision_agree = 0
    prob_diffs = []
    disagreements = []
    for payload in events:
        event_id = payload["event_id"]
        live = eval_rows.get(event_id)
        if live is None or live.get("status") not in {"benign", "alert"}:
            continue
        detector_input = event_to_detector_input(
            NetworkEvent.model_validate(payload)
        )
        result = detector.predict(detector_input)
        offline_attack = bool(result.get("is_attack"))
        live_attack = bool(live.get("decision_high_precision"))
        live_prob = live.get("attack_probability")
        offline_prob = result.get("attack_probability")
        compared += 1
        if offline_attack == live_attack:
            decision_agree += 1
        if (
            live_prob is not None and offline_prob is not None
            and math.isfinite(float(offline_prob))
            and math.isfinite(float(live_prob))
        ):
            prob_diffs.append(abs(float(offline_prob) - float(live_prob)))
        if offline_attack != live_attack and len(disagreements) < 50:
            disagreements.append({
                "event_id": event_id,
                "live_decision": live_attack,
                "offline_decision": offline_attack,
                "live_probability": live_prob,
                "offline_probability": offline_prob,
            })
    agreement = decision_agree / max(1, compared)
    return {
        "events_compared": compared,
        "decision_agreement": agreement,
        "disagreement_count": compared - decision_agree,
        "disagreement_rate": 1.0 - agreement,
        "max_abs_probability_diff": (
            float(max(prob_diffs)) if prob_diffs else None
        ),
        "mean_abs_probability_diff": (
            float(np.mean(prob_diffs)) if prob_diffs else None
        ),
        "disagreements_sample": disagreements,
        "serving_bug_threshold": 0.001,
        "serving_bug": (1.0 - agreement) > 0.001,
    }


def evaluate_gate(per_file: dict[str, Any]) -> dict[str, Any]:
    files = {}
    for name, report in per_file.items():
        eligible_attack = report["eligible_attack_rows"]
        files[name] = {
            "attack_rows": report["attack_rows"],
            "risk_attack_rows_excluded": report["risk_attack_rows"],
            "eligible_attack_rows": eligible_attack,
            "recall_at_1pct_fpr": report["recall_at_1pct_fpr"],
            "benign_fpr_high_precision": report["benign_fpr_high_precision"],
        }
    eligible = {
        name: g for name, g in files.items()
        if g["eligible_attack_rows"] >= 500
    }
    recalls = [g["recall_at_1pct_fpr"] for g in eligible.values()
               if g["recall_at_1pct_fpr"] is not None]
    fprs = [g["benign_fpr_high_precision"] for g in eligible.values()]
    gate = {
        "rule": GATE_RULE,
        "files": files,
        "eligible_files": sorted(eligible),
        "mean_recall_at_1pct_fpr": (
            float(np.mean(recalls)) if recalls else None),
        "worst_file_recall_at_1pct_fpr": (
            float(np.min(recalls)) if recalls else None),
        "max_benign_fpr_high_precision": (
            float(np.max(fprs)) if fprs else None),
    }
    if not eligible:
        gate["result"] = "FAIL (no eligible attack files)"
    elif (gate["mean_recall_at_1pct_fpr"] >= 0.70
          and gate["worst_file_recall_at_1pct_fpr"] >= 0.50
          and gate["max_benign_fpr_high_precision"] <= 0.05):
        gate["result"] = "PASS"
    else:
        gate["result"] = "FAIL"
    return gate


def reconcile_events(
    manifest_ids: set[str],
    eval_rows: dict[str, dict[str, Any]],
    sends: list[dict[str, Any]],
    payload_count: int,
) -> dict[str, Any]:
    """sent = scored + skipped/malformed + missing; never silent."""
    matched = manifest_ids & set(eval_rows)
    missing = sorted(manifest_ids - set(eval_rows))
    status_counts: dict[str, int] = {}
    for eid in matched:
        status = str(eval_rows[eid].get("status"))
        status_counts[status] = status_counts.get(status, 0) + 1
    scored = status_counts.get("benign", 0) + status_counts.get("alert", 0)
    sent = len(sends) if sends else payload_count
    unexplained = sent - scored - sum(
        v for k, v in status_counts.items() if k not in {"benign", "alert"}
    )
    return {
        "events_in_manifest": int(len(manifest_ids)),
        "events_sent": int(sent),
        "eval_log_rows_for_run": int(len(matched)),
        "scored": int(scored),
        "by_status": status_counts,
        "missing_from_eval_log": len(missing),
        "missing_sample": missing[:20],
        "unexplained_gap": int(max(0, unexplained)),
        "reconciled": len(missing) == 0 and unexplained <= 0,
        "consumer_caught_up": len(missing) == 0,
    }


def group_metrics(
    df: pd.DataFrame,
    score_col: str = "raw_score",
) -> dict[str, Any]:
    """Metrics for one group frame (must contain decision/score columns)."""
    truth_attack = (df["mapped_family"] != "Benign").to_numpy()
    scores = df[score_col].to_numpy(dtype=np.float64)
    out: dict[str, Any] = {"support": int(len(df))}
    benign = ~truth_attack
    attack = truth_attack
    out["support_benign"] = int(benign.sum())
    out["support_attack"] = int(attack.sum())
    for point in ("high_precision", "high_recall"):
        col = f"decision_{point}"
        if col in df:
            flagged = df[col].fillna(False).astype(bool).to_numpy()
            tp = int(np.sum(flagged & attack))
            fp = int(np.sum(flagged & benign))
            fn = int(np.sum(~flagged & attack))
            tn = int(np.sum(~flagged & benign))
            out[point] = {
                "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "recall": float(tp / max(1, tp + fn)),
                "precision": float(tp / max(1, tp + fp)),
                "fpr": float(fp / max(1, fp + tn)),
                "recall_wilson95": wilson_interval(tp, tp + fn),
            }
    for fpr_target in (0.01, 0.05):
        entry = recall_at_fpr_masked(
            scores, attack, benign, fpr_target
        )
        out[f"recall_at_fpr_{int(fpr_target * 100)}pct"] = entry
    try:
        out["roc_auc"] = float(roc_auc_score(
            attack.astype(int), scores)) if attack.any() and benign.any() \
            else None
        out["pr_auc"] = float(average_precision_score(
            attack.astype(int), scores)) if attack.any() else None
    except ValueError:
        out["roc_auc"] = None
        out["pr_auc"] = None
    labels = np.where(attack, "attack", "benign")
    ece, _bins = train._ece(labels, scores)
    out["calibration_ece"] = float(ece)
    out["score_distribution"] = {
        "benign": quantiles(scores[benign]) if benign.any() else {"n": 0},
        "attack": quantiles(scores[attack]) if attack.any() else {"n": 0},
    }
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--eval-log", type=Path, default=None,
                        help="default <run_dir>/eval_log.jsonl")
    parser.add_argument("--skip-backend", action="store_true",
                        help="in-process mode: no Kafka/backend verification")
    parser.add_argument("--backend-url", default="http://127.0.0.1:8080")
    parser.add_argument("--parity", action="store_true", default=True)
    parser.add_argument("--no-parity", dest="parity", action="store_false")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s %(message)s")

    run_dir = args.run_dir
    manifest_json = json.loads(
        (run_dir / "manifest.json").read_text(encoding="utf-8"))
    run_id = manifest_json["run_id"]
    sub = run_dir / "smoke" if args.smoke else run_dir
    manifest_csv = sub / "manifest.csv"
    manifest_df = pd.read_csv(manifest_csv)
    events_path = sub / "events.jsonl"
    sends_path = sub / "sends.jsonl"
    eval_log_path = args.eval_log or (run_dir / "eval_log.jsonl")

    payloads = {p["event_id"]: p for p in (
        json.loads(line) for line in events_path.open(encoding="utf-8")
        if line.strip()
    )}
    eval_rows = {
        str(r.get("event_id")): r for r in read_jsonl(eval_log_path)
        if str(r.get("event_id", "")).startswith("eval-")
    }
    sends = read_jsonl(sends_path)
    send_ts = {s["event_id"]: float(s["send_unix"]) for s in sends}

    # ---- reconciliation ----------------------------------------------------
    manifest_ids = set(manifest_df["event_id"])
    reconciliation = reconcile_events(
        manifest_ids, eval_rows, sends, len(payloads)
    )

    # ---- joined frame ------------------------------------------------------
    records = []
    for _, mrow in manifest_df.iterrows():
        eid = str(mrow["event_id"])
        ev = eval_rows.get(eid, {})
        payload = payloads.get(eid, {})
        records.append({
            "event_id": eid,
            "file": mrow["file"],
            "row_index": int(mrow["row_index"]),
            "original_label": mrow["original_label"],
            "mapped_family": mrow["mapped_family"],
            "label_quality_risk": bool(mrow["label_quality_risk"]),
            "chunk_index": int(mrow["chunk_index"]),
            "status": ev.get("status"),
            "available": ev.get("available"),
            "raw_score": ev.get("raw_score"),
            "attack_probability": ev.get("attack_probability"),
            "decision_high_precision": ev.get("decision_high_precision"),
            "decision_high_recall": ev.get("decision_high_recall"),
            "predicted_family": ev.get("predicted_family"),
            "attack_family": ev.get("attack_family"),
            "threat_class": ev.get("threat_class"),
            "model_version": ev.get("model_version"),
            "feature_coverage": ev.get("feature_coverage"),
            "processing_time_ms": ev.get("processing_time_ms"),
            "src_ip": payload.get("src_ip"),
            "dst_ip": payload.get("dst_ip"),
            "dst_port": payload.get("dst_port"),
            "features": payload.get("features", {}),
        })
    df = pd.DataFrame(records)
    # raw_score may be null for rules-only/skipped rows; fall back to prob
    df["score"] = df["raw_score"].fillna(df["attack_probability"])
    df["score"] = df["score"].astype(float)
    scored_df = df[df["status"].isin(["benign", "alert"])].copy()

    # ---- backend verification ----------------------------------------------
    backend_report: dict[str, Any] = {"mode": "skipped"}
    alert_links: dict[str, dict[str, Any]] = {}
    api_status_codes: dict[str, Any] = {}
    if not args.skip_backend:
        username = os.environ.get("ADMIN_USERNAME", "admin")
        password = os.environ.get("ADMIN_PASSWORD", "test-secret-password")
        client = BackendClient(args.backend_url, username, password)
        try:
            client.login()
            prefix = f"eval-{run_id}"
            backend_alerts = client.alerts_by_event_prefix(prefix)
            expected_alerts = set(
                scored_df.loc[
                    scored_df["decision_high_precision"] == True,  # noqa: E712
                    "event_id",
                ]
            )
            found_alerts = set(backend_alerts) & expected_alerts
            backend_report = {
                "mode": "live",
                "expected_flagged_events": int(len(expected_alerts)),
                "alerts_found_in_backend": int(len(found_alerts)),
                "alerts_missing_in_backend": int(
                    len(expected_alerts - set(backend_alerts))
                ),
                "unexpected_eval_alerts": int(
                    len(set(backend_alerts) - expected_alerts)
                ),
                "status_codes": client.status_codes,
            }
            # latency: send -> alert timestamp
            latencies = []
            for eid, alert in backend_alerts.items():
                if eid not in send_ts:
                    continue
                ts = alert.get("timestamp")
                if not ts:
                    continue
                try:
                    alert_ts = pd.Timestamp(ts).timestamp()
                except (ValueError, TypeError):
                    continue
                lat = alert_ts - send_ts[eid]
                if 0 <= lat < 3600:
                    latencies.append(lat)
            backend_report["latency_seconds"] = quantiles(
                np.asarray(latencies)
            ) if latencies else {"n": 0}
            # link alerts + incidents for the events table
            incident_by_src: dict[str, dict[str, Any]] = {}
            try:
                for inc in client.incidents_all():
                    src = inc.get("srcIp")
                    if src and src not in incident_by_src:
                        incident_by_src[src] = inc
            except Exception as exc:  # noqa: BLE001
                log.warning("incident fetch failed: %s", exc)
            for eid, alert in backend_alerts.items():
                src = alert.get("srcIp")
                inc = incident_by_src.get(src) or {}
                alert_links[eid] = {
                    "alert_id": alert.get("id"),
                    "alert_uuid": alert.get("alertId"),
                    "attack_type": alert.get("attackType"),
                    "confidence": alert.get("confidence"),
                    "incident_id": inc.get("id"),
                    "incident_status": inc.get("status"),
                }
            api_status_codes = client.status_codes
        except Exception as exc:  # noqa: BLE001
            backend_report = {
                "mode": "error", "error": str(exc)[:300],
            }
            log.warning("backend verification failed: %s", exc)

    # ---- per-group metrics --------------------------------------------------
    def group_report(frame: pd.DataFrame) -> dict[str, Any]:
        return group_metrics(frame)

    per_file: dict[str, Any] = {}
    for file_name, gdf in scored_df.groupby("file"):
        eligible_mask = ~(
            gdf["label_quality_risk"].astype(bool)
            & (gdf["mapped_family"] != "Benign")
        )
        attack_rows = int((gdf["mapped_family"] != "Benign").sum())
        risk_attack = int(
            (gdf["label_quality_risk"].astype(bool)
             & (gdf["mapped_family"] != "Benign")).sum()
        )
        eligible = gdf[eligible_mask]
        attack_mask = (eligible["mapped_family"] != "Benign").to_numpy()
        benign_mask = (eligible["mapped_family"] == "Benign").to_numpy()
        scores = eligible["score"].to_numpy(dtype=np.float64)
        hp_entry = recall_at_fpr_masked(
            scores, attack_mask, benign_mask, 0.01
        )
        hp_threshold = None
        # benign FPR at high_precision operating point
        hp_flagged = eligible["decision_high_precision"].fillna(False) \
            .astype(bool).to_numpy()
        benign = eligible["mapped_family"] == "Benign"
        fpr_hp = float(
            np.sum(hp_flagged & benign.to_numpy())
            / max(1, int(benign.sum()))
        )
        per_file[file_name] = {
            **group_report(gdf),
            "attack_rows": attack_rows,
            "risk_attack_rows": risk_attack,
            "eligible_attack_rows": attack_rows - risk_attack,
            "recall_at_1pct_fpr": hp_entry["recall"],
            "benign_fpr_high_precision": fpr_hp,
        }

    per_label: dict[str, Any] = {}
    for label, gdf in scored_df.groupby("original_label"):
        if label == "Benign":
            continue
        entry = group_report(gdf)
        entry["label_quality_risk"] = bool(
            gdf["label_quality_risk"].iloc[0]
        )
        entry["mapped_family"] = str(gdf["mapped_family"].iloc[0])
        per_label[str(label)] = entry

    # pooled
    pooled = group_report(scored_df)

    # ---- family results -----------------------------------------------------
    bundle = artifacts.load_verified_bundle(MODEL_PATH)
    bundle_family_labels = set(bundle.get("family_labels") or [])
    truth_attack = scored_df["mapped_family"] != "Benign"
    flagged = scored_df["decision_high_precision"].fillna(False) \
        .astype(bool).to_numpy()
    unknown_mask = (
        scored_df["predicted_family"].astype(str) == "UNKNOWN_ANOMALY"
    ).to_numpy()
    family_results: dict[str, Any] = {"seen": {}, "unseen": {}}
    for family in sorted(set(scored_df.loc[truth_attack, "mapped_family"])):
        mask = (truth_attack & (scored_df["mapped_family"] == family)) \
            .to_numpy()
        support = int(mask.sum())
        if support == 0:
            continue
        top = scored_df.loc[
            mask & flagged, "predicted_family"
        ].value_counts()
        entry = {
            "support": support,
            "seen_in_training": family in bundle_family_labels,
            "recall_high_precision": float(np.mean(flagged[mask])),
            "recall_wilson95": wilson_interval(
                int(np.sum(flagged[mask])), support),
            "unknown_anomaly_share": float(np.mean(unknown_mask[mask])),
            "family_agreement_share": float(np.mean(
                scored_df.loc[mask & flagged, "predicted_family"]
                == family)) if (mask & flagged).any() else None,
            "predicted_family_top": {
                str(k): int(v) for k, v in top.head(5).items()
            },
        }
        bucket = "seen" if family in bundle_family_labels else "unseen"
        family_results[bucket][family] = entry
    seen_attack = truth_attack & scored_df["mapped_family"].isin(
        bundle_family_labels).to_numpy()
    unseen_attack = truth_attack & ~scored_df["mapped_family"].isin(
        bundle_family_labels).to_numpy()
    family_results["seen_family_unknown_routing_rate"] = (
        float(np.mean(unknown_mask[seen_attack]))
        if seen_attack.any() else None
    )
    family_results["unseen_family_unknown_routing_rate"] = (
        float(np.mean(unknown_mask[unseen_attack]))
        if unseen_attack.any() else None
    )
    family_results["unseen_family_support"] = int(unseen_attack.sum())

    # ---- score reference + PSI ----------------------------------------------
    reference = score_reference_2017()
    psi_report = {"status": "skipped"}
    transformed_rows = None
    selected_names: list[str] = []
    try:
        detector = Detector(MODEL_PATH)
        events = [payloads[eid] for eid in manifest_ids
                  if eid in payloads]
        transformed, selected_names, kept = \
            offline_transformed_features(detector, events)
        if transformed.shape[0]:
            psi_report = drift_psi_for_rows(transformed, selected_names)
            psi_report["rows_used"] = int(transformed.shape[0])
            psi_report["events_without_row"] = int(
                len(events) - transformed.shape[0])
        else:
            psi_report = {"status": "no_rows"}
    except Exception as exc:  # noqa: BLE001
        psi_report = {"status": "error", "error": str(exc)[:300]}
        log.warning("PSI computation failed: %s", exc)

    # ---- parity ---------------------------------------------------------------
    parity = {"status": "skipped"}
    if args.parity:
        try:
            parity = parity_check(
                [payloads[eid] for eid in manifest_ids if eid in payloads],
                eval_rows,
            )
        except Exception as exc:  # noqa: BLE001
            parity = {"status": "error", "error": str(exc)[:300]}
            log.warning("parity check failed: %s", exc)

    # ---- application metrics ---------------------------------------------------
    health: dict[str, Any] = {}
    if not args.skip_backend:
        try:
            with urllib.request.urlopen(
                "http://127.0.0.1:8000/health", timeout=10
            ) as resp:
                health = json.loads(resp.read())
        except Exception:
            health = {}
    status_json = {}
    status_path = run_dir / "status.json"
    if status_path.is_file():
        try:
            status_json = json.loads(status_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            status_json = {}
    app_metrics = {
        "mode_note": manifest_json.get("mode_note"),
        "replay_state": status_json.get("state"),
        "replay_elapsed_seconds": status_json.get("elapsed_seconds"),
        "events_per_second": (
            round(status_json.get("sent", 0)
                  / max(status_json.get("elapsed_seconds") or 1e-9, 1e-9), 2)
            if status_json.get("sent") else None
        ),
        "consumer_caught_up": reconciliation["consumer_caught_up"],
        "ai_service_health": {
            "status": (health.get("status")
                       or (health.get("detector") or {}).get("status")),
            "dlq_count": ((health.get("detector") or {}).get("dlq_count")),
            "metrics": (health.get("metrics") or {}),
        } if health else {},
        "api_status_codes": api_status_codes,
        "processing_time_ms": quantiles(
            scored_df["processing_time_ms"].dropna().to_numpy(dtype=float)
        ),
    }

    # ---- missed / false-alarm samples ------------------------------------------
    missed = scored_df[
        (scored_df["mapped_family"] != "Benign")
        & (scored_df["decision_high_precision"] != True)  # noqa: E712
    ].copy()
    false_alarms = scored_df[
        (scored_df["mapped_family"] == "Benign")
        & (scored_df["decision_high_precision"] == True)  # noqa: E712
    ].copy()

    def sample_rows(frame: pd.DataFrame, n: int) -> list[dict[str, Any]]:
        out = []
        for _, row in frame.head(n).iterrows():
            feats = row["features"] if isinstance(row["features"], dict) else {}
            top_feats = dict(list(feats.items())[:12])
            out.append({
                "event_id": row["event_id"],
                "file": row["file"],
                "original_label": row["original_label"],
                "mapped_family": row["mapped_family"],
                "score": float(row["score"]),
                "predicted_family": row["predicted_family"],
                "features_sample": top_feats,
                "alert_link": alert_links.get(row["event_id"]),
            })
        return out

    # ---- events table rows ------------------------------------------------------
    event_rows = []
    for _, row in scored_df.iterrows():
        event_rows.append({
            "event_id": row["event_id"],
            "file": row["file"],
            "original_label": row["original_label"],
            "mapped_family": row["mapped_family"],
            "label_quality_risk": bool(row["label_quality_risk"]),
            "score": float(row["score"]),
            "decision_high_precision": (
                None if pd.isna(row["decision_high_precision"])
                else bool(row["decision_high_precision"])
            ),
            "decision_high_recall": (
                None if pd.isna(row["decision_high_recall"])
                else bool(row["decision_high_recall"])
            ),
            "predicted_family": (
                None if pd.isna(row["predicted_family"])
                else str(row["predicted_family"])
            ),
            "processing_time_ms": row["processing_time_ms"],
            "alert_link": alert_links.get(row["event_id"]),
        })

    gate = evaluate_gate(per_file)
    if not reconciliation["reconciled"]:
        # Spec: report the gap; do not accept metrics until explained.
        gate["result"] = (
            "FAIL (reconciliation incomplete: "
            f"{reconciliation['missing_from_eval_log']} missing, "
            f"{reconciliation['unexplained_gap']} unexplained)"
        )
        log.error(
            "Reconciliation failed: %s", json.dumps(reconciliation)
        )

    output = {
        "schema_version": 1,
        "evaluation": "external_validation_cic2018_live_replay",
        "run_id": run_id,
        "smoke": bool(args.smoke),
        "mode": manifest_json.get("mode", "no-history"),
        "mode_note": manifest_json.get("mode_note"),
        "sampling_note": manifest_json.get("sampling_note"),
        "model": {
            "path": "models/detector.joblib",
            "artifact_verified_sha256": True,
            "model_version": bundle.get("model_version"),
            "deployed_model_tested": True,
            "note": (
                "Deployed artifact scored live through the Kafka serving "
                "path in no-history mode (unique synthetic src/dst per "
                "event); window-feature path NOT externally validated."
            ),
        },
        "manifest": {
            "events": int(len(manifest_df)),
            "manifest_csv_sha256": manifest_json.get("manifest_csv_sha256"),
            "label_counts": manifest_json.get("label_counts"),
            "files": {
                name: {
                    "rows_in": meta.get("rows_in"),
                    "rows_clean": meta.get("rows_clean"),
                    "rows_dropped": meta.get("rows_dropped"),
                    "has_src_ip": meta.get("has_src_ip"),
                    "has_dst_ip": meta.get("has_dst_ip"),
                    "has_timestamp": meta.get("has_timestamp"),
                }
                for name, meta in (manifest_json.get("files") or {}).items()
            },
        },
        "reconciliation": reconciliation,
        "backend": backend_report,
        "pooled": pooled,
        "per_file": per_file,
        "per_label": per_label,
        "family_results": family_results,
        "score_reference_2017": reference,
        "drift_psi": psi_report,
        "parity": parity,
        "application_metrics": app_metrics,
        "gate": gate,
        "missed_attacks_sample": sample_rows(missed, 20),
        "false_alarms_sample": sample_rows(false_alarms, 20),
        "events": event_rows,
        "counts": {
            "sent": reconciliation["events_sent"],
            "scored": int(reconciliation["scored"]),
            "alerts_hp": int(
                scored_df["decision_high_precision"].fillna(False)
                .astype(bool).sum()
            ),
            "alerts_hr": int(
                scored_df["decision_high_recall"].fillna(False)
                .astype(bool).sum()
            ),
            "dlq": ((health.get("detector") or {}).get("dlq_count")),
            "missed_attacks": int(len(missed)),
            "false_alarms": int(len(false_alarms)),
        },
    }

    out_path = args.out or (sub / "comparison.json")
    out_path.write_text(
        json.dumps(output, indent=2, allow_nan=False), encoding="utf-8"
    )
    print(json.dumps({
        "gate": gate["result"],
        "mean_recall_at_1pct_fpr": gate["mean_recall_at_1pct_fpr"],
        "worst_file_recall_at_1pct_fpr":
            gate["worst_file_recall_at_1pct_fpr"],
        "max_benign_fpr_high_precision":
            gate["max_benign_fpr_high_precision"],
        "reconciliation": reconciliation["by_status"],
        "parity_agreement": (parity or {}).get("decision_agreement"),
        "out": str(out_path),
    }, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
