"""Phase 5.1 evasion checks (exploratory).

Perturbs sampled CICIDS flow records and measures the recall change of the
deployed detector. Perturbations are synthetic transformations of the CSV
fields — they approximate, but do not replicate, real adversarial captures.

Evasions:
  slow_rate       — 4x duration, rates divided by 4 (low-and-slow)
  pad_packets     — +50% packet/byte counts (padding)
  spread_sources  — Source IP rewritten to many distinct addresses so the
                    60-second per-source window features fragment
  timing_jitter   — timestamps shifted by a deterministic pseudo-random
                    0-300s offset (reordering preserved per source where
                    possible; out-of-order flows are skipped by design)

Usage:
    PYTHONPATH=ai-service python scripts/adversarial_evasion.py \
        --csv data/TrafficLabelling/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv \
        --attack-sample 400 --benign-sample 200
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector.features import parse_flow_timestamps
from detector.predict import MODEL_PATH, Detector

ATTACK_LABELS_EXCLUDE = {"BENIGN"}


def _sample_rows(csv_path: Path, attack_n: int, benign_n: int):
    """Deterministic sample of attack and benign rows."""
    rng = np.random.default_rng(20261205)
    pools: dict[str, list[pd.DataFrame]] = {"attack": [], "benign": []}
    counts = {"attack": 0, "benign": 0}
    targets = {"attack": attack_n * 3, "benign": benign_n * 3}
    for chunk in pd.read_csv(
        csv_path, chunksize=200_000, encoding="cp1252", low_memory=False,
        on_bad_lines="skip",
    ):
        labels = chunk[" Label"].astype(str).str.strip()
        for kind, mask in (
            ("attack", ~labels.isin(ATTACK_LABELS_EXCLUDE)),
            ("benign", labels == "BENIGN"),
        ):
            if counts[kind] >= targets[kind]:
                continue
            picked = chunk[mask]
            if picked.empty:
                continue
            remaining = targets[kind] - counts[kind]
            if len(picked) > remaining:
                picked = picked.sample(
                    n=remaining, random_state=int(rng.integers(1 << 30))
                )
            pools[kind].append(picked)
            counts[kind] += len(picked)
        if all(counts[k] >= targets[k] for k in targets):
            break
    frames = {}
    for kind, needed in (("attack", attack_n), ("benign", benign_n)):
        if not pools[kind]:
            frames[kind] = pd.DataFrame()
            continue
        frame = pd.concat(pools[kind])
        if len(frame) > needed:
            frame = frame.sample(
                n=needed, random_state=int(rng.integers(1 << 30))
            )
        frames[kind] = frame
    return frames["attack"], frames["benign"]


def _to_event(row: pd.Series) -> dict:
    return {str(key).strip(): value for key, value in row.items()
            if key != " Label"}


def _perturb(events: list[dict], mode: str, seed: int = 7) -> list[dict]:
    rng = np.random.default_rng(seed)
    out = []
    for event in events:
        ev = dict(event)
        if mode == "slow_rate":
            for key in ("Flow Duration",):
                if key in ev:
                    ev[key] = float(ev[key]) * 4.0
            for key in ("Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s",
                        "Bwd Packets/s", "Flow IAT Mean", "Flow IAT Max",
                        "Flow IAT Min", "Fwd IAT Mean", "Bwd IAT Mean"):
                if key in ev:
                    try:
                        ev[key] = float(ev[key]) / 4.0
                    except (TypeError, ValueError):
                        pass
        elif mode == "pad_packets":
            for key in ("Total Fwd Packets", "Total Backward Packets",
                        "Subflow Fwd Packets", "Subflow Bwd Packets",
                        "Total Length of Fwd Packets",
                        "Total Length of Bwd Packets",
                        "Subflow Fwd Bytes", "Subflow Bwd Bytes"):
                if key in ev:
                    try:
                        ev[key] = float(ev[key]) * 1.5
                    except (TypeError, ValueError):
                        pass
        elif mode == "spread_sources":
            index = len(out)
            ev["Source IP"] = f"198.51.100.{index % 250 + 1}"
        elif mode == "timing_jitter":
            stamp = ev.get("Timestamp", ev.get(" Timestamp"))
            if isinstance(stamp, str):
                try:
                    parsed = parse_flow_timestamps(pd.Series([stamp])).iloc[0]
                    if pd.isna(parsed):
                        raise ValueError("unparseable timestamp")
                    shifted = parsed + pd.Timedelta(
                        seconds=int(rng.integers(0, 300))
                    )
                    ev["Timestamp"] = shifted.strftime("%Y-%m-%d %H:%M:%S")
                except (ValueError, TypeError):
                    pass
        out.append(ev)
    return out


def _score(detector: Detector, events: list[dict], is_attack_truth) -> dict:
    results = [detector.predict(event) for event in events]
    unavailable = sum(1 for r in results if not r.get("available"))
    hp = ((detector.bundle or {}).get("operating_points") or {}).get(
        "high_precision", {}
    )
    hr = ((detector.bundle or {}).get("operating_points") or {}).get(
        "high_recall", {}
    )
    threshold = float(hp.get("threshold",
                             (detector.bundle or {}).get("binary_threshold", 0.5)))
    hr_threshold = hr.get("threshold")
    attack_idx = [i for i, t in enumerate(is_attack_truth) if t]
    benign_idx = [i for i, t in enumerate(is_attack_truth) if not t]

    def recall(threshold_value):
        if not attack_idx:
            return None
        hits = sum(
            1 for i in attack_idx
            if results[i].get("available")
            and float(results[i].get("attack_probability", 0.0))
            >= threshold_value
        )
        return hits / len(attack_idx)

    def fpr(threshold_value):
        if not benign_idx:
            return None
        fps = sum(
            1 for i in benign_idx
            if results[i].get("available")
            and float(results[i].get("attack_probability", 0.0))
            >= threshold_value
        )
        return fps / len(benign_idx)

    return {
        "events": len(events),
        "unavailable": unavailable,
        "attack_events": len(attack_idx),
        "benign_events": len(benign_idx),
        "recall_high_precision": recall(threshold),
        "fpr_high_precision": fpr(threshold),
        "recall_high_recall": (
            recall(float(hr_threshold)) if hr_threshold is not None else None
        ),
        "fpr_high_recall": (
            fpr(float(hr_threshold)) if hr_threshold is not None else None
        ),
        "thresholds": {"high_precision": threshold,
                       "high_recall": hr_threshold},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    parser.add_argument("--attack-sample", type=int, default=400)
    parser.add_argument("--benign-sample", type=int, default=200)
    parser.add_argument("--modes", nargs="+",
                        default=["baseline", "slow_rate", "pad_packets",
                                 "spread_sources", "timing_jitter"])
    parser.add_argument("--output", type=Path,
                        default=ROOT / "results" / "adversarial_evasion.json")
    args = parser.parse_args(argv)

    detector = Detector(args.model)
    if detector.bundle is None:
        raise SystemExit(f"Model failed to load: {detector.degraded_reason}")

    attack_df, benign_df = _sample_rows(
        args.csv, args.attack_sample, args.benign_sample
    )
    if attack_df.empty or benign_df.empty:
        raise SystemExit("Could not sample both attack and benign rows")

    attack_events = [_to_event(row) for _, row in attack_df.iterrows()]
    benign_events = [_to_event(row) for _, row in benign_df.iterrows()]
    # Window features are per-source and timestamp-ordered; score each
    # population separately in timestamp order (the two populations use
    # disjoint sources in this capture, so ordering between them is moot).
    def _event_time(event: dict) -> float:
        stamp = event.get(" Timestamp", event.get("Timestamp"))
        try:
            parsed = parse_flow_timestamps(pd.Series([stamp])).iloc[0]
            if pd.isna(parsed):
                return float("inf")
            return float(parsed.timestamp())
        except (ValueError, TypeError):
            return float("inf")

    attack_events.sort(key=_event_time)
    benign_events.sort(key=_event_time)

    report: dict[str, Any] = {
        "exploratory": True,
        "model_version": detector.bundle.get("model_version"),
        "csv": str(args.csv),
        "attack_sample": len(attack_events),
        "benign_sample": len(benign_events),
        "modes": {},
    }
    for mode in args.modes:
        # Window stores are stateful and reject replayed/out-of-order
        # per-key timestamps, so each mode gets a fresh detector.
        detector = Detector(args.model)
        if mode == "baseline":
            attack_eval = _score(detector, attack_events,
                                 [True] * len(attack_events))
            benign_eval = _score(detector, benign_events,
                                 [False] * len(benign_events))
        else:
            attack_perturbed = _perturb(attack_events, mode)
            benign_perturbed = _perturb(benign_events, mode)
            attack_perturbed.sort(key=_event_time)
            benign_perturbed.sort(key=_event_time)
            attack_eval = _score(
                detector, attack_perturbed,
                [True] * len(attack_perturbed),
            )
            benign_eval = _score(
                detector, benign_perturbed,
                [False] * len(benign_perturbed),
            )
        report["modes"][mode] = {
            "attack": attack_eval,
            "benign": benign_eval,
        }
        print(f"{mode}: recall_hp={attack_eval['recall_high_precision']} "
              f"fpr_hp={benign_eval['fpr_high_precision']}", flush=True)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
