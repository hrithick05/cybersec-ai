"""Phase 6 detector reconciliation replay.

Replays a full CICIDS capture CSV in capture order through the real serving
path — ``producer.row_to_event`` -> ``NetworkEvent`` JSON ->
``DetectionConsumer.handle_value`` -> ``DetectorService.predict`` — with the
deployed artifact and its high-precision operating point, keeping ground-truth
labels side-by-side (labels are never sent to the detector).

Window state is warmed by the replay itself: every flow is observed by the
streaming past-only window stores before it is scored, exactly as in
production. Metrics are reported for the full file and for the tail after a
warm-up prefix so cold-start effects are visible separately.

Usage::

    PYTHONPATH=ai-service python scripts/phase6_detector_replay.py \
        --csv data/TrafficLabelling/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv \
        --out results/phase6_detector_replay.json
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector.predict import MODEL_PATH
from detector_service import DetectorService
from streaming.detector_service import DetectionConsumer
from streaming.producer import row_to_event

WARMUP_EVENTS = 5000


class _RecordingDetector:
    """Keep predictions for only the current ordered micro-batch."""

    def __init__(self, service: DetectorService) -> None:
        self.service = service
        self.results: dict[str, dict] = {}

    def predict(self, event: dict):
        result = self.service.predict(event)
        self.results = {str(result.get("correlation_id") or ""): result}
        return result

    def predict_batch(self, events: list[dict]):
        results = self.service.predict_batch(events)
        self.results = {
            str(result.get("correlation_id") or ""): result
            for result in results
        }
        return results


class _CapturingProducer:
    def __init__(self) -> None:
        self.alerts = []

    def send(self, topic, key=None, value=None):
        self.alerts.append(json.loads(value))

    def flush(self):
        pass

    def close(self):
        pass


def _labels_and_events(
    csv_path: Path, limit: int | None, counts: dict[str, int]
):
    reader = pd.read_csv(
        csv_path, chunksize=10_000, encoding="cp1252",
        low_memory=False, on_bad_lines="skip",
    )
    counts["source_rows_read"] = 0
    counts["valid_events"] = 0
    row_index = 0
    for chunk in reader:
        chunk.columns = [str(c).strip() for c in chunk.columns]
        label_col = next(
            (c for c in chunk.columns if c.replace(" ", "").lower() == "label"),
            None,
        )
        for record in chunk.to_dict("records"):
            counts["source_rows_read"] += 1
            label = (
                str(record.get(label_col, "BENIGN")).strip().upper()
                if label_col else "BENIGN"
            )
            event = row_to_event(
                record, capture_file=csv_path.name,
                row_index=row_index,
            )
            row_index += 1
            if event is not None:
                yield label, event
                counts["valid_events"] += 1
                if limit is not None and counts["valid_events"] >= limit:
                    return


def _metrics(rows: list[dict], threshold: float | None = None) -> dict:
    tp = fp = fn = tn = 0
    per_label = defaultdict(lambda: {"attack": 0, "detected": 0})
    probs_attack, probs_benign = [], []
    for row in rows:
        is_attack_label = row["label"] != "BENIGN"
        prob = row.get("attack_probability")
        flagged = (
            row["status"] == "alert"
            if threshold is None
            else prob is not None and float(prob) >= threshold
        )
        if prob is not None:
            (probs_attack if is_attack_label else probs_benign).append(prob)
        if is_attack_label:
            per_label[row["label"]]["attack"] += 1
            if flagged:
                per_label[row["label"]]["detected"] += 1
            tp += int(flagged)
            fn += int(not flagged)
        else:
            tn += int(not flagged)
            fp += int(flagged)

    def _prf(tp_, fp_, fn_, tn_):
        prec = tp_ / (tp_ + fp_) if tp_ + fp_ else None
        rec = tp_ / (tp_ + fn_) if tp_ + fn_ else None
        fpr = fp_ / (fp_ + tn_) if fp_ + tn_ else None
        return {"precision": prec, "recall": rec, "fpr": fpr,
                "tp": tp_, "fp": fp_, "fn": fn_, "tn": tn_}

    return {
        "overall": _prf(tp, fp, fn, tn),
        "per_label": {
            label: {
                "support": v["attack"],
                "recall": (
                    v["detected"] / v["attack"] if v["attack"] else None
                ),
            }
            for label, v in sorted(per_label.items())
        },
        "score_summary": {
            "attack_prob_p50": (
                sorted(probs_attack)[len(probs_attack) // 2]
                if probs_attack else None
            ),
            "benign_prob_p50": (
                sorted(probs_benign)[len(probs_benign) // 2]
                if probs_benign else None
            ),
            "benign_prob_p99": (
                sorted(probs_benign)[int(len(probs_benign) * 0.99)]
                if probs_benign else None
            ),
        },
    }


def _threshold_for_fpr(scores: list[float], target_fpr: float) -> float:
    if not scores:
        raise ValueError("Cannot calibrate a threshold without benign scores")
    ordered = sorted(float(score) for score in scores)
    allowed_false_positives = math.floor(target_fpr * len(ordered))
    if allowed_false_positives == 0:
        return math.nextafter(ordered[-1], math.inf)
    threshold = ordered[len(ordered) - allowed_false_positives]
    while sum(score >= threshold for score in ordered) > allowed_false_positives:
        threshold = math.nextafter(threshold, math.inf)
    return threshold


def _tenant_calibration(rows: list[dict]) -> list[dict]:
    benign_calibration = [
        row["attack_probability"]
        for row in rows
        if row["label"] == "BENIGN"
        and row["attack_probability"] is not None
        and row["capture_index"] % 2 == 0
    ]
    holdout = [
        row for row in rows
        if row["label"] != "BENIGN" or row["capture_index"] % 2 == 1
    ]
    options = []
    for target_fpr in (0.001, 0.01, 0.05):
        threshold = _threshold_for_fpr(benign_calibration, target_fpr)
        calibration_fpr = sum(
            score >= threshold for score in benign_calibration
        ) / len(benign_calibration)
        options.append({
            "calibration": "capture-specific benign half (even capture rows)",
            "evaluation_split": (
                "odd-row benign holdout plus all attack rows; "
                "single capture, not a production tenant baseline"
            ),
            "target_fpr": target_fpr,
            "threshold": threshold,
            "calibration_benign_support": len(benign_calibration),
            "evaluation_support": {
                "benign": sum(row["label"] == "BENIGN" for row in holdout),
                "attack": sum(row["label"] != "BENIGN" for row in holdout),
            },
            "calibration_fpr": calibration_fpr,
            "evaluation_metrics": _metrics(holdout, threshold),
        })
    return options


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--model-path", type=Path, default=MODEL_PATH)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--warmup", type=int, default=WARMUP_EVENTS)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive")
    if args.warmup < 0 or args.batch_size < 1:
        parser.error("--warmup must be non-negative and --batch-size positive")

    service = DetectorService(args.model_path)
    detector = _RecordingDetector(service)
    producer = _CapturingProducer()
    consumer = DetectionConsumer(
        detector, alert_producer=producer, topic="replay",
        alert_topic="alerts.replay", group_id="replay",
        stats_interval_seconds=60.0, batch_size=args.batch_size,
    )

    rows: list[dict] = []
    started = time.perf_counter()
    last_log = started
    capture_index = 0
    pending: list[tuple[str, Any]] = []
    source_counts: dict[str, int] = {}

    def process_batch(batch: list[tuple[str, Any]]) -> None:
        nonlocal capture_index, last_log
        statuses = consumer.handle_values([
            event.model_dump_json() for _, event in batch
        ])
        for (label, event), status in zip(batch, statuses):
            result = detector.results.get(event.event_id, {})
            rows.append({
                "label": label,
                "capture_index": capture_index,
                "status": status.get("status"),
                "attack_probability": result.get("attack_probability"),
                "is_attack": result.get("is_attack"),
                "attack_family": result.get("attack_family"),
                "threat_class": result.get("threat_class"),
                "available": result.get("available"),
                "reason": result.get("reason"),
            })
            capture_index += 1
        now = time.perf_counter()
        if now - last_log > 30:
            rate = len(rows) / (now - started)
            print(f"[replay] {len(rows)} events, {rate:.1f}/s", flush=True)
            last_log = now

    for label, event in _labels_and_events(
        args.csv, args.limit, source_counts
    ):
        pending.append((label, event))
        if len(pending) == args.batch_size:
            process_batch(pending)
            pending = []
    if pending:
        process_batch(pending)

    elapsed = time.perf_counter() - started
    warm = rows[args.warmup:] if len(rows) > args.warmup else rows
    manifest = service.detector.bundle or {}
    tenant_options = _tenant_calibration(rows)
    effective_threshold = manifest.get("binary_threshold")
    report = {
        "csv": str(args.csv),
        "model_version": manifest.get("model_version"),
        "artifact_path": str(args.model_path),
        "artifact_sha256": (
            (service.detector.bundle or {}).get("artifact_sha256")
        ),
        "artifact_verified": service.detector.artifact_verified,
        "binary_threshold": manifest.get("binary_threshold"),
        "operating_point": (manifest.get("operating_points") or {})
            .get("high_precision"),
        "events": len(rows),
        "source_rows_read": source_counts.get("source_rows_read", 0),
        "rows_without_valid_event": (
            source_counts.get("source_rows_read", 0) - len(rows)
        ),
        "batch_size": args.batch_size,
        "elapsed_seconds": round(elapsed, 1),
        "events_per_second": round(len(rows) / elapsed, 2) if elapsed else None,
        "consumer_stats": consumer._stats,
        "alerts_published": len(producer.alerts),
        "full_file": _metrics(rows),
        "after_warmup": _metrics(warm),
        "tenant_benign_threshold_options": tenant_options,
        "threshold_options_on_full_capture": [
            {
                "basis": "deployed high_precision",
                "threshold": effective_threshold,
                "metrics": _metrics(rows, effective_threshold),
            },
            *[
                {
                    "basis": (
                        f"capture benign calibration target FPR "
                        f"{option['target_fpr']:.1%}"
                    ),
                    "threshold": option["threshold"],
                    "metrics": _metrics(rows, option["threshold"]),
                }
                for option in tenant_options
            ],
        ],
        "warmup_events": args.warmup,
        "consumer_threshold_override": consumer.detection_threshold,
        "effective_deployed_threshold": effective_threshold,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({
        "events": report["events"],
        "recall": report["after_warmup"]["overall"]["recall"],
        "fpr": report["after_warmup"]["overall"]["fpr"],
        "alerts": report["alerts_published"],
        "eps": report["events_per_second"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
