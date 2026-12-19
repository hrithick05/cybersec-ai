"""Prepare and reconcile a labeled CICIDS2017 Docker demo replay."""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from streaming.producer import row_to_event

LOG = logging.getLogger("cicids2017_demo")
DEMO_LABEL = "demo: not evidence of performance"
DEFAULT_DATA_DIR = ROOT / "data" / "TrafficLabelling"
DEFAULT_RESULTS_ROOT = ROOT / "results" / "external_run"
DEFAULT_STAGING_FILE = ROOT / ".replay_staging" / "events.jsonl"

# Equal family quotas, with two thousand benign rows for false-alarm counts.
SAMPLE_PLAN: dict[str, dict[str, int]] = {
    "Tuesday-WorkingHours.pcap_ISCX.csv": {
        "BENIGN": 400,
        "FTP_PATATOR": 1_000,
        "SSH_PATATOR": 1_000,
    },
    "Wednesday-workingHours.pcap_ISCX.csv": {
        "BENIGN": 400,
        "DOS_GOLDENEYE": 400,
        "DOS_HULK": 400,
        "DOS_SLOWHTTPTEST": 400,
        "DOS_SLOWLORIS": 400,
    },
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv": {
        "BENIGN": 400,
        "WEB_BRUTE_FORCE": 1_327,
        "WEB_XSS": 652,
        "WEB_SQL_INJECTION": 21,
    },
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv": {
        "BENIGN": 400,
        "DDOS": 400,
    },
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv": {
        "BENIGN": 400,
        "PORTSCAN": 2_000,
    },
}

FAMILY_BY_STRATUM = {
    "BENIGN": "Benign",
    "DDOS": "DoS",
    "DOS_GOLDENEYE": "DoS",
    "DOS_HULK": "DoS",
    "DOS_SLOWHTTPTEST": "DoS",
    "DOS_SLOWLORIS": "DoS",
    "PORTSCAN": "PortScan",
    "FTP_PATATOR": "Brute Force",
    "SSH_PATATOR": "Brute Force",
    "WEB_BRUTE_FORCE": "Web Attack",
    "WEB_SQL_INJECTION": "Web Attack",
    "WEB_XSS": "Web Attack",
}

DEMO_MODEL_TAGS = {"demo-simulated", "docker-validation-synthetic"}


def canonical_stratum(label: object) -> str | None:
    normalized = re.sub(r"[^a-z0-9]+", "", str(label).strip().lower())
    if normalized == "benign":
        return "BENIGN"
    if normalized == "ddos":
        return "DDOS"
    if normalized == "portscan":
        return "PORTSCAN"
    if normalized == "ftppatator":
        return "FTP_PATATOR"
    if normalized == "sshpatator":
        return "SSH_PATATOR"
    if normalized == "dosgoldeneye":
        return "DOS_GOLDENEYE"
    if normalized == "doshulk":
        return "DOS_HULK"
    if normalized == "dosslowhttptest":
        return "DOS_SLOWHTTPTEST"
    if normalized == "dosslowloris":
        return "DOS_SLOWLORIS"
    if normalized.startswith("webattack"):
        if "bruteforce" in normalized:
            return "WEB_BRUTE_FORCE"
        if "sqlinjection" in normalized:
            return "WEB_SQL_INJECTION"
        if "xss" in normalized:
            return "WEB_XSS"
    return None


def _column_map(columns: list[object]) -> dict[str, str]:
    return {
        re.sub(r"[^a-z0-9]+", "", str(column).strip().lower()): str(column).strip()
        for column in columns
    }


def _valid_ip(value: object) -> bool:
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _sample_capture(
    path: Path,
    quotas: dict[str, int],
    seed: int,
    chunk_size: int,
) -> tuple[list[dict[str, Any]], dict[str, int], int]:
    reservoirs: dict[str, list[tuple[float, int, dict[str, Any]]]] = {
        key: [] for key in quotas
    }
    eligible: Counter[str] = Counter()
    rng = np.random.default_rng(seed)
    absolute_row = 0

    for chunk in pd.read_csv(
        path,
        chunksize=chunk_size,
        encoding="cp1252",
        low_memory=False,
        on_bad_lines="skip",
    ):
        columns = _column_map(list(chunk.columns))
        required = ("label", "sourceip", "destinationip", "timestamp")
        missing = [key for key in required if key not in columns]
        if missing:
            raise ValueError(f"{path.name} is missing columns: {missing}")

        chunk.columns = [str(column).strip() for column in chunk.columns]
        normalized = _column_map(list(chunk.columns))
        labels = chunk[normalized["label"]].fillna("").astype(str).str.strip()
        strata = labels.map(canonical_stratum)
        source = chunk[normalized["sourceip"]].fillna("").astype(str).str.strip()
        destination = (
            chunk[normalized["destinationip"]].fillna("").astype(str).str.strip()
        )
        timestamps = pd.to_datetime(
            chunk[normalized["timestamp"]],
            dayfirst=True,
            utc=True,
            errors="coerce",
        )
        valid = (
            source.ne("")
            & destination.ne("")
            & source.str.lower().ne("nan")
            & destination.str.lower().ne("nan")
            & timestamps.notna()
            & strata.isin(quotas)
        ).to_numpy()
        priorities = rng.random(len(chunk))

        for stratum, quota in quotas.items():
            positions = np.flatnonzero(valid & strata.eq(stratum).to_numpy())
            eligible[stratum] += len(positions)
            if not len(positions):
                continue
            local_count = min(quota, len(positions))
            local_order = np.argpartition(
                priorities[positions], local_count - 1
            )[:local_count]
            candidates = reservoirs[stratum]
            for position in positions[local_order]:
                row = chunk.iloc[int(position)].to_dict()
                candidates.append((
                    float(priorities[position]),
                    absolute_row + int(position),
                    row,
                ))
            candidates.sort(key=lambda item: item[0])
            del candidates[quota:]

        absolute_row += len(chunk)

    selected: list[dict[str, Any]] = []
    for stratum, quota in quotas.items():
        if eligible[stratum] < quota or len(reservoirs[stratum]) != quota:
            raise ValueError(
                f"{path.name} stratum {stratum} has {eligible[stratum]} "
                f"eligible rows; {quota} required"
            )
        for _, row_index, row in reservoirs[stratum]:
            source_ip = row.get("Source IP")
            destination_ip = row.get("Destination IP")
            if not _valid_ip(source_ip) or not _valid_ip(destination_ip):
                raise ValueError(
                    f"{path.name} row {row_index} has an invalid source or "
                    "destination IP"
                )
            original_label = str(row.get("Label", "")).strip()
            selected.append({
                "file": path.name,
                "row_index": row_index,
                "row": row,
                "original_label": original_label,
                "stratum": stratum,
                "family": FAMILY_BY_STRATUM[stratum],
            })
    return selected, dict(eligible), absolute_row


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def prepare_run(
    run_id: str,
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    results_root: Path = DEFAULT_RESULTS_ROOT,
    staging_file: Path = DEFAULT_STAGING_FILE,
    seed: int = 2017,
    chunk_size: int = 20_000,
    sample_plan: dict[str, dict[str, int]] | None = None,
) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", run_id):
        raise ValueError("run id must contain only letters, digits, dot, '_' or '-'")
    plan = sample_plan or SAMPLE_PLAN
    run_dir = results_root / run_id
    if run_dir.exists():
        raise FileExistsError(f"Run directory already exists: {run_dir}")

    selected: list[dict[str, Any]] = []
    file_eligible: dict[str, dict[str, int]] = {}
    file_rows: dict[str, int] = {}
    for file_index, (name, quotas) in enumerate(plan.items()):
        path = data_dir / name
        if not path.is_file():
            raise FileNotFoundError(f"Missing CICIDS2017 capture: {path}")
        file_rows_selected, eligible, rows_read = _sample_capture(
            path, quotas, seed + file_index, chunk_size
        )
        selected.extend(file_rows_selected)
        file_eligible[name] = eligible
        file_rows[name] = rows_read
        LOG.info(
            "Selected %s rows from %s (read %s rows)",
            len(file_rows_selected), name, rows_read,
        )

    expected_count = sum(sum(quotas.values()) for quotas in plan.values())
    if len(selected) != expected_count:
        raise ValueError(
            f"Sample contains {len(selected)} rows; {expected_count} required"
        )

    file_order = {name: index for index, name in enumerate(plan)}
    for row in selected:
        row["event"] = row_to_event(
            row["row"],
            capture_file=row["file"],
            row_index=row["row_index"],
            demo_label=DEMO_LABEL,
            event_id="pending",
        )
        if row["event"] is None:
            raise ValueError(
                f"{row['file']} row {row['row_index']} has no numeric features"
            )
        if not row["event"].timestamp:
            raise ValueError(f"{row['file']} has no timestamp column")

    selected.sort(key=lambda row: (
        datetime.fromisoformat(row["event"].timestamp),
        file_order[row["file"]],
        row["row_index"],
    ))

    manifest_events: list[dict[str, Any]] = []
    event_jsonl: list[str] = []
    original_labels: Counter[str] = Counter()
    families: Counter[str] = Counter()
    for index, row in enumerate(selected, start=1):
        event_id = f"eval-{run_id}-{index:05d}"
        event = row["event"].model_copy(update={"event_id": event_id})
        payload = json.loads(event.model_dump_json())
        payload_keys = {str(key).strip().lower() for key in payload}
        feature_keys = {
            str(key).strip().lower() for key in payload.get("features", {})
        }
        forbidden = {
            "label", "original_label", "raw_label", "family",
            "mapped_family", "label_quality_risk", "ground_truth",
            "is_attack", "attack", "target", "class", "class_label",
        }
        if payload_keys & forbidden or feature_keys & forbidden:
            raise ValueError("Ground-truth data leaked into a prepared event")
        if payload["demo_label"] != DEMO_LABEL:
            raise ValueError("Prepared event is missing the demo warning label")
        event_jsonl.append(event.model_dump_json())
        manifest_events.append({
            "event_id": event_id,
            "original_label": row["original_label"],
            "family": row["family"],
            "file": row["file"],
            "source_row": row["row_index"],
        })
        original_labels[row["original_label"]] += 1
        families[row["family"]] += 1

    manifest = {
        "schema_version": 1,
        "run_id": run_id,
        "dataset": "CICIDS2017 TrafficLabelling",
        "demo_label": DEMO_LABEL,
        "mode": "stratified-live-cicids2017",
        "mode_note": (
            f"{DEMO_LABEL}. This is a labeled training-data replay, not a "
            "performance evaluation."
        ),
        "sampling_note": (
            "Deterministic seeded stratified sample: 2,000 benign, 2,000 DoS, "
            "2,000 PortScan, 2,000 brute-force, and 2,000 web-attack flows. "
            "Selected rows retain real IPs and are globally timestamp ordered."
        ),
        "seed": seed,
        "totals": {
            "events": expected_count,
            "benign": families["Benign"],
            "attack": expected_count - families["Benign"],
            "smoke_events": 0,
        },
        "label_counts": dict(sorted(original_labels.items())),
        "family_counts": dict(sorted(families.items())),
        "strata_quotas": plan,
        "eligible_rows": file_eligible,
        "source_rows_read": file_rows,
        "events": manifest_events,
    }

    run_dir.mkdir(parents=True)
    # Persist ground truth before making the payload available to the producer.
    _write_json(run_dir / "manifest.json", manifest)
    _write_json(run_dir / "status.json", {
        "run_id": run_id,
        "state": "prepared",
        "total_events": expected_count,
        "sent": 0,
        "failed": 0,
        "finished": False,
        "demo_label": DEMO_LABEL,
    })
    staging_file.parent.mkdir(parents=True, exist_ok=True)
    staging_file.write_text("\n".join(event_jsonl) + "\n", encoding="utf-8")
    LOG.info(
        "Wrote manifest before producer payload: run=%s events=%s label=%s",
        run_id, expected_count, DEMO_LABEL,
    )
    return manifest


def confusion(events: list[dict[str, Any]], decision: str) -> dict[str, int | float]:
    tp = fp = fn = tn = 0
    for event in events:
        flagged = event.get(decision)
        if not isinstance(flagged, bool):
            continue
        actual_attack = event["mapped_family"] != "Benign"
        if actual_attack and flagged:
            tp += 1
        elif actual_attack:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "recall": tp / max(1, tp + fn),
        "precision": tp / max(1, tp + fp),
        "false_alarm_rate": fp / max(1, fp + tn),
    }


def build_comparison(
    manifest: dict[str, Any],
    eval_rows: dict[str, dict[str, Any]],
    *,
    producer_sent: int,
    producer_failed: int,
    detector_received: int,
    dlq_count: int,
    duplicate_eval_rows: int = 0,
) -> dict[str, Any]:
    manifest_events = manifest["events"]
    event_ids = {row["event_id"] for row in manifest_events}
    matched_ids = event_ids & set(eval_rows)
    missing_ids = sorted(event_ids - matched_ids)
    status_counts = Counter(
        str(eval_rows[event_id].get("status", "unknown"))
        for event_id in matched_ids
    )
    score_rows: list[dict[str, Any]] = []
    per_label: dict[str, dict[str, Any]] = {}
    per_label_predictions: dict[str, Counter[str]] = defaultdict(Counter)
    prediction_counts: dict[str, Counter[str]] = defaultdict(Counter)
    model_versions: set[str] = set()

    for truth in manifest_events:
        result = eval_rows.get(truth["event_id"], {})
        probability = result.get("attack_probability")
        if isinstance(probability, (int, float)) and math.isfinite(probability):
            score = float(probability)
        else:
            score = None
        hp = result.get("decision_high_precision")
        hr = result.get("decision_high_recall")
        predicted_family = result.get("predicted_family")
        if predicted_family is not None:
            predicted_family = str(predicted_family)
        if result.get("model_version"):
            model_versions.add(str(result["model_version"]))
        row = {
            "event_id": truth["event_id"],
            "file": truth["file"],
            "original_label": truth["original_label"],
            "mapped_family": truth["family"],
            "label_quality_risk": False,
            "status": result.get("status", "missing"),
            "score": score,
            "decision_high_precision": hp if isinstance(hp, bool) else None,
            "decision_high_recall": hr if isinstance(hr, bool) else None,
            "predicted_family": predicted_family,
            "processing_time_ms": result.get("processing_time_ms"),
            "alert_link": {},
        }
        score_rows.append(row)

        label = truth["original_label"]
        record = per_label.setdefault(label, {
            "family": truth["family"],
            "support": 0,
            "detected": 0,
            "missed": 0,
            "false_alarms": 0,
            "correctly_benign": 0,
            "not_scored": 0,
            "predicted_family_counts": {},
            "by_threshold": {
                name: {
                    "detected": 0,
                    "missed": 0,
                    "false_alarms": 0,
                    "correctly_benign": 0,
                    "not_scored": 0,
                }
                for name in ("high_precision", "high_recall")
            },
        })
        record["support"] += 1
        if result.get("status") not in {"alert", "benign"}:
            record["not_scored"] += 1
        for threshold, decision in (
            ("high_precision", hp),
            ("high_recall", hr),
        ):
            metrics = record["by_threshold"][threshold]
            if result.get("status") not in {"alert", "benign"}:
                metrics["not_scored"] += 1
                continue
            if truth["family"] == "Benign":
                if decision is True:
                    metrics["false_alarms"] += 1
                else:
                    metrics["correctly_benign"] += 1
            elif decision is True:
                metrics["detected"] += 1
            else:
                metrics["missed"] += 1
        if truth["family"] == "Benign":
            if hp is True:
                record["false_alarms"] += 1
            elif hp is False:
                record["correctly_benign"] += 1
            continue
        if hp is True:
            record["detected"] += 1
            predicted = predicted_family or "UNKNOWN"
            per_label_predictions[label][predicted] += 1
            prediction_counts[truth["family"]][predicted] += 1
        elif hp is False:
            record["missed"] += 1

    for label, predictions in per_label_predictions.items():
        per_label[label]["predicted_family_counts"] = dict(
            sorted(predictions.items())
        )
    for record in per_label.values():
        for metrics in record["by_threshold"].values():
            if record["family"] == "Benign":
                metrics["false_alarm_rate"] = metrics["false_alarms"] / max(
                    1,
                    metrics["false_alarms"] + metrics["correctly_benign"],
                )
                metrics["recall"] = None
            else:
                metrics["recall"] = metrics["detected"] / max(
                    1, metrics["detected"] + metrics["missed"]
                )
                metrics["false_alarm_rate"] = None

    matrices = {
        "high_precision": confusion(score_rows, "decision_high_precision"),
        "high_recall": confusion(score_rows, "decision_high_recall"),
    }
    benign_rows = [
        row for row in score_rows if row["mapped_family"] == "Benign"
    ]
    false_alarms = sum(
        row["decision_high_precision"] is True for row in benign_rows
    )
    attacks = [
        row for row in score_rows if row["mapped_family"] != "Benign"
    ]
    alerts_hp = sum(
        row["decision_high_precision"] is True for row in score_rows
    )
    alerts_hr = sum(
        row["decision_high_recall"] is True for row in score_rows
    )
    scored = status_counts.get("alert", 0) + status_counts.get("benign", 0)
    unexplained_gap = producer_sent - sum(status_counts.values())
    reconciliation_ok = (
        producer_sent == len(manifest_events)
        and producer_failed == 0
        and detector_received == producer_sent
        and not missing_ids
        and duplicate_eval_rows == 0
        and unexplained_gap == 0
    )
    status = {
        "run_id": manifest["run_id"],
        "state": "complete" if reconciliation_ok else "failed",
        "total_events": len(manifest_events),
        "sent": producer_sent,
        "failed": producer_failed,
        "detector_received": detector_received,
        "finished": True,
        "demo_label": DEMO_LABEL,
    }
    comparison = {
        "schema_version": 1,
        "evaluation": (
            "cicids2017_contiguous_demo_replay"
            if manifest.get("mode") == "contiguous-full-flow-block"
            else "cicids2017_stratified_demo_replay"
        ),
        "run_id": manifest["run_id"],
        "demo_only": True,
        "demo_label": DEMO_LABEL,
        "mode": manifest["mode"],
        "mode_note": manifest["mode_note"],
        "sampling_note": manifest["sampling_note"],
        "model": {
            "model_version": (
                min(model_versions) if len(model_versions) == 1 else None
            ),
            "note": "Scored by the live Docker detector; event labels were not sent.",
        },
        "manifest": {
            "events": len(manifest_events),
            "label_counts": manifest["label_counts"],
            "family_counts": manifest["family_counts"],
        },
        "reconciliation": {
            "events_in_manifest": len(event_ids),
            "events_sent": producer_sent,
            "eval_log_rows_for_run": len(matched_ids),
            "scored": scored,
            "by_status": dict(sorted(status_counts.items())),
            "missing_from_eval_log": len(missing_ids),
            "missing_sample": missing_ids[:20],
            "duplicate_eval_rows": duplicate_eval_rows,
            "unexplained_gap": max(0, unexplained_gap),
            "reconciled": reconciliation_ok,
            "consumer_caught_up": not missing_ids
            and detector_received == producer_sent,
        },
        "counts": {
            "sent": producer_sent,
            "scored": scored,
            "alerts_hp": alerts_hp,
            "alerts_hr": alerts_hr,
            "dlq": dlq_count,
            "missed_attacks": sum(
                row["decision_high_precision"] is False for row in attacks
            ),
            "false_alarms": false_alarms,
        },
        "confusion_matrix": matrices,
        "per_label": dict(sorted(per_label.items())),
        "family_results": {
            "alert_predictions_by_true_family": {
                family: {
                    "alerts": sum(predictions.values()),
                    "predicted_family_counts": dict(sorted(predictions.items())),
                }
                for family, predictions in sorted(prediction_counts.items())
            }
        },
        "gate": {
            "result": "DEMO ONLY",
            "rule": (
                "No performance gate applies to this labeled training-data replay."
            ),
            "mean_recall_at_1pct_fpr": None,
            "worst_file_recall_at_1pct_fpr": None,
            "max_benign_fpr_high_precision": None,
        },
        "events": score_rows,
    }
    return {"status": status, "comparison": comparison}


def finalize_run(
    run_id: str,
    *,
    eval_log: Path,
    producer_sent: int,
    producer_failed: int,
    detector_received: int,
    dlq_count: int,
    results_root: Path = DEFAULT_RESULTS_ROOT,
) -> dict[str, Any]:
    run_dir = results_root / run_id
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_ids = {row["event_id"] for row in manifest["events"]}
    eval_rows: dict[str, dict[str, Any]] = {}
    duplicates = 0
    with eval_log.open(encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            event_id = row.get("event_id")
            if event_id not in manifest_ids:
                continue
            if event_id in eval_rows:
                duplicates += 1
                continue
            eval_rows[event_id] = row

    result = build_comparison(
        manifest,
        eval_rows,
        producer_sent=producer_sent,
        producer_failed=producer_failed,
        detector_received=detector_received,
        dlq_count=dlq_count,
        duplicate_eval_rows=duplicates,
    )
    result["comparison"]["run_dir"] = str(run_dir)
    result["comparison"]["eval_log_lines"] = sum(
        1 for line in eval_log.open(encoding="utf-8") if line.strip()
    )
    _write_json(run_dir / "comparison.json", result["comparison"])
    _write_json(run_dir / "status.json", result["status"])
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    prepare = subparsers.add_parser("prepare")
    prepare.add_argument("--run-id", required=True)
    prepare.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    prepare.add_argument("--results-root", type=Path, default=DEFAULT_RESULTS_ROOT)
    prepare.add_argument("--staging-file", type=Path, default=DEFAULT_STAGING_FILE)
    prepare.add_argument("--seed", type=int, default=2017)
    prepare.add_argument("--chunk-size", type=int, default=20_000)

    finalize = subparsers.add_parser("finalize")
    finalize.add_argument("--run-id", required=True)
    finalize.add_argument("--eval-log", type=Path, required=True)
    finalize.add_argument("--producer-sent", type=int, required=True)
    finalize.add_argument("--producer-failed", type=int, required=True)
    finalize.add_argument("--detector-received", type=int, required=True)
    finalize.add_argument("--dlq-count", type=int, required=True)
    finalize.add_argument("--results-root", type=Path, default=DEFAULT_RESULTS_ROOT)
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    if args.command == "prepare":
        manifest = prepare_run(
            args.run_id,
            data_dir=args.data_dir,
            results_root=args.results_root,
            staging_file=args.staging_file,
            seed=args.seed,
            chunk_size=args.chunk_size,
        )
        print(json.dumps({
            "run_id": manifest["run_id"],
            "demo_label": manifest["demo_label"],
            "events": manifest["totals"]["events"],
            "label_counts": manifest["label_counts"],
            "manifest_written_before_payload": True,
        }, ensure_ascii=False))
        return 0

    result = finalize_run(
        args.run_id,
        eval_log=args.eval_log,
        producer_sent=args.producer_sent,
        producer_failed=args.producer_failed,
        detector_received=args.detector_received,
        dlq_count=args.dlq_count,
        results_root=args.results_root,
    )
    comparison = result["comparison"]
    print(json.dumps({
        "run_id": args.run_id,
        "demo_label": DEMO_LABEL,
        "reconciled": comparison["reconciliation"]["reconciled"],
        "counts": comparison["counts"],
        "confusion_matrix": comparison["confusion_matrix"]["high_precision"],
        "per_label": comparison["per_label"],
        "first_20_alerts": [
            {
                "event_id": event["event_id"],
                "true_label": event["original_label"],
                "true_family": event["mapped_family"],
                "predicted_family": event["predicted_family"],
            }
            for event in comparison["events"]
            if event["decision_high_precision"] is True
        ][:20],
    }, ensure_ascii=False, indent=2))
    return 0 if comparison["reconciliation"]["reconciled"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
