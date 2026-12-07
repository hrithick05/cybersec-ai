"""Build the stratified replay set for the CIC-IDS-2018 live validation.

Reads the downloaded slice (``$CIC2018_DIR``, default ``C:\\datasets\\cic2018``)
produced by ``scripts/fetch_cic2018.py``, applies the same schema mapping and
cleaning as the offline evaluator, draws a seeded stratified sample, and
writes — **before anything is sent** — the replay manifest and the exact
``network.events`` payloads.

Sampling (pre-registered in docs/external_validation.md):

* up to 10,000 Benign rows (allocated across files proportionally to each
  file's clean benign count),
* up to 1,000 rows per original attack label (all rows when fewer),
* at most 25,000 events total, plus a 500-row smoke set.

The sample is **stratified, not the natural class mix**: recall and FPR are
valid; precision and alert counts depend on the mix and are reported as such.

Input mode: the slice files have no Src/Dst IP columns, so every event gets a
unique synthetic source AND destination address from 10.0.0.0/8 derived from a
counter only — never from the label. Real destination ports, protocols and
timestamps (explicit ``dd/MM/yyyy HH:MM:SS`` format, ISO-8601 fallback to file
order) are preserved. This is "no-history mode": the deployed model was
trained with per-source and per-destination history; here every flow looks
like a first-time source, so this is not the model at its best and the
window-feature path is NOT externally validated.

Outputs under ``results/external_run/<run_id>/``:

* ``events.jsonl``      — NetworkEvent payloads in replay order
* ``manifest.csv``      — event_id, file, row_index, original_label,
                          mapped_family, label_quality_risk, chunk_index,
                          byte_start, byte_end
* ``manifest.json``     — run metadata + SHA-256 of manifest.csv
* ``smoke/``            — same three files for the 500-row smoke replay
* ``status.json``       — initial run state (updated by replay/compare)

Usage::

    PYTHONPATH=ai-service python scripts/build_eval_set.py [--seed 2018]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector.external import cic2018  # noqa: E402
from detector.features import (  # noqa: E402
    make_features,
    normalize_name,
)

RESULTS_DIR = ROOT / "results" / "external_run"
DEFAULT_SLICE_DIR = Path(r"C:\datasets\cic2018")

BENIGN_CAP = 10_000
ATTACK_LABEL_CAP = 1_000
TOTAL_CAP = 25_000
SMOKE_ROWS = 500
SEED = 2018

# Synthetic endpoint ranges (inside 10.0.0.0/8, never label-derived). Distinct
# /16s for source and destination so the two namespaces cannot collide.
SRC_BASE = (10, 250, 0, 0)
DST_BASE = (10, 251, 0, 0)

NO_HISTORY_NOTE = (
    "no-history mode: the deployed model was trained with per-source and "
    "per-destination history; here every flow looks like a first-time "
    "source, so this is not the model at its best and the window-feature "
    "path is NOT externally validated."
)
SAMPLING_NOTE = (
    "stratified sample, not the natural class mix: recall and FPR are "
    "valid, but precision and alert counts depend on the mix."
)

log = logging.getLogger("build_eval_set")

_METADATA_NORMALIZED = {
    "timestamp", "sourceip", "source_ip", "destinationip", "destination_ip",
    "sourceport", "source_port", "destinationport", "destination_port",
    "flowid", "flow_id", "label",
}


def synthetic_ip(base: tuple[int, int, int, int], counter: int) -> str:
    """Deterministic 10.x address from a counter — the ONLY input is n."""
    return f"{base[0]}.{base[1]}.{(counter >> 8) & 0xFF}.{counter & 0xFF}"


def assign_endpoints(counters: np.ndarray) -> tuple[list[str], list[str]]:
    """Map event-order counters to (src_ip, dst_ip) pairs.

    This function's only input is the integer counter sequence; it has no
    access to labels, features, or file names (tested in
    ai-service/tests/test_external_replay.py).
    """
    src = [synthetic_ip(SRC_BASE, int(n)) for n in counters]
    dst = [synthetic_ip(DST_BASE, int(n)) for n in counters]
    return src, dst


def parse_2018_timestamp(value: Any) -> str | None:
    """Explicit-format parse of 'dd/MM/yyyy HH:MM:SS' -> ISO-8601 UTC."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    text = str(value).strip()
    if not text or text.lower() == "nan":
        return None
    try:
        parsed = pd.to_datetime(
            text, dayfirst=True, utc=True, errors="raise",
            format="mixed",
        )
    except (ValueError, TypeError):
        return None
    if pd.isna(parsed):
        return None
    return parsed.isoformat()


def file_order_timestamp(row_index: int, fallback_base: str) -> str:
    """Deterministic timestamp from file order when parsing fails."""
    base = pd.Timestamp(fallback_base)
    return (base + pd.Timedelta(seconds=int(row_index))).isoformat()


def clean_slice_frame(
    csv_path: Path,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load one slice CSV, map schema, compute base features, clean.

    Returns a frame with one row per *clean* record carrying ``row_index``
    (0-based position in the slice CSV), ``raw_label``, ``family``,
    ``label_quality_risk``, ``chunk_index``/``byte_start``/``byte_end`` and
    every produced feature column, plus audit counts.
    """
    frame = pd.read_csv(csv_path, encoding="cp1252", low_memory=False)
    frame.columns = [str(c).strip() for c in frame.columns]
    renamed, _mapped, _unmapped = cic2018.rename_frame(frame)

    label_col = next(
        (c for c in renamed.columns if normalize_name(c) == "label"), None
    )
    if label_col is None:
        raise ValueError(f"{csv_path.name}: no Label column")
    raw_labels = renamed[label_col].map(cic2018.normalize_raw_label)

    feature_source_columns = [
        c for c in renamed.columns
        if c != label_col
        and normalize_name(c) not in _METADATA_NORMALIZED
    ]
    features = make_features(
        renamed, feature_source_columns, window_feature_mode="none"
    )
    produced_columns = list(features.columns)

    numeric = features.apply(pd.to_numeric, errors="coerce")
    numeric = numeric.replace([np.inf, -np.inf], np.nan)
    valid = numeric.notna().all(axis=1) & raw_labels.notna()

    # destination_port is required window metadata at serve time; rows
    # without it would be skipped as unavailable, so they are unclean here.
    dst_port_col = next(
        (c for c in renamed.columns if normalize_name(c) == "destinationport"),
        None,
    )
    if dst_port_col is not None:
        dst_port = pd.to_numeric(renamed[dst_port_col], errors="coerce")
        valid &= dst_port.notna()

    clean_features = numeric.loc[valid].astype(np.float32)
    clean_labels = raw_labels.loc[valid].astype(str)
    row_index = pd.Series(
        np.arange(len(frame), dtype=np.int64), index=frame.index
    ).loc[valid]

    out = clean_features.copy()
    out["row_index"] = row_index.to_numpy()
    out["raw_label"] = clean_labels.to_numpy()
    audit = {
        "rows_in": int(len(frame)),
        "rows_clean": int(len(out)),
        "rows_dropped": int((~valid).sum()),
        "produced_columns": produced_columns,
        "has_src_ip": any(
            normalize_name(c) in {"srcip", "sourceip"} for c in renamed.columns
        ),
        "has_dst_ip": any(
            normalize_name(c) in {"dstip", "destinationip"}
            for c in renamed.columns
        ),
        "has_timestamp": any(
            normalize_name(c) == "timestamp" for c in renamed.columns
        ),
    }
    return out, audit


def allocate_benign_quota(
    clean_counts: dict[str, int], cap: int
) -> dict[str, int]:
    """Proportional (largest-remainder) per-file benign quotas summing <= cap."""
    total = sum(clean_counts.values())
    if total <= 0 or cap <= 0:
        return {name: 0 for name in clean_counts}
    keep = min(cap, total)
    exact = {name: keep * count / total for name, count in clean_counts.items()}
    quota = {name: int(np.floor(value)) for name, value in exact.items()}
    remainder = keep - sum(quota.values())
    order = sorted(
        clean_counts,
        key=lambda name: (exact[name] - quota[name], name),
        reverse=True,
    )
    for name in order[:remainder]:
        quota[name] += 1
    return quota


def sample_eval_rows(
    per_file: dict[str, pd.DataFrame],
    slice_label_counts: dict[str, dict[str, int]],
    rng: np.random.Generator,
) -> pd.DataFrame:
    """Seeded stratified sample across files -> one combined frame."""
    # ---- benign: pooled cap, allocated proportionally across files --------
    benign_counts = {
        name: int((frame["raw_label"] == "Benign").sum())
        for name, frame in per_file.items()
    }
    quotas = allocate_benign_quota(benign_counts, BENIGN_CAP)
    benign_parts = []
    for file_name, quota in quotas.items():
        if quota <= 0:
            continue
        pool = per_file[file_name]
        pool = pool[pool["raw_label"] == "Benign"]
        take = min(quota, len(pool))
        if take <= 0:
            continue
        picked = pool.sample(n=take, random_state=int(rng.integers(2**31)))
        benign_parts.append(picked)

    # ---- attack labels: pooled cap per original label ---------------------
    attack_parts: dict[str, list[pd.DataFrame]] = {}
    for file_name, frame in per_file.items():
        attacks = frame[frame["raw_label"] != "Benign"]
        if attacks.empty:
            continue
        for label, group in attacks.groupby("raw_label", sort=False):
            attack_parts.setdefault(str(label), []).append(group)

    attack_rows = []
    for label, parts in sorted(attack_parts.items()):
        pool = pd.concat(parts, ignore_index=True)
        take = min(ATTACK_LABEL_CAP, len(pool))
        picked = (
            pool.sample(n=take, random_state=int(rng.integers(2**31)))
            if take < len(pool) else pool
        )
        attack_rows.append(picked)

    combined = pd.concat(benign_parts + attack_rows, ignore_index=True)
    combined = combined.sample(
        frac=1.0, random_state=int(rng.integers(2**31))
    ).reset_index(drop=True)
    if len(combined) > TOTAL_CAP:
        combined = combined.sample(
            n=TOTAL_CAP, random_state=int(rng.integers(2**31))
        ).reset_index(drop=True)

    # ---- provenance + labels ---------------------------------------------
    info = [cic2018.map_cic2018_label(v) for v in combined["raw_label"]]
    combined["mapped_family"] = [i["family"] for i in info]
    slice_counts = {
        label: sum(
            counts.get(label, 0) for counts in slice_label_counts.values()
        )
        for label in set().union(*slice_label_counts.values())
    } if slice_label_counts else {}
    combined["label_quality_risk"] = [
        bool(
            cic2018.is_label_quality_risk(label)
            or slice_counts.get(label, 0) < 500
        )
        for label in combined["raw_label"]
    ]
    return combined


def row_to_event_payload(
    row: pd.Series,
    *,
    file_name: str,
    event_id: str,
    timestamp_fallback: str,
    feature_columns: list[str],
) -> dict[str, Any]:
    features: dict[str, float] = {}
    for col in feature_columns:
        value = row.get(col)
        if value is None or pd.isna(value):
            continue
        features[str(col)] = float(value)
    timestamp = parse_2018_timestamp(row.get("_timestamp_raw"))
    if timestamp is None:
        timestamp = file_order_timestamp(
            int(row["row_index"]), timestamp_fallback
        )
    dst_port = row.get("dst_port")
    protocol = row.get("protocol")
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "src_ip": row["src_ip"],
        "dst_ip": row["dst_ip"],
        "src_port": None,
        "dst_port": (
            int(dst_port)
            if dst_port is not None and not pd.isna(dst_port) else None
        ),
        "protocol": (
            int(protocol)
            if protocol is not None and not pd.isna(protocol) else None
        ),
        "features": features,
        "capture_file": file_name,
        "eval_run": True,
    }


def build_run(
    slice_dir: Path,
    run_id: str,
    seed: int,
    out_root: Path = RESULTS_DIR,
) -> dict[str, Any]:
    manifest_path = slice_dir / "manifest.json"
    slice_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if slice_manifest.get("smoke"):
        raise ValueError("Refusing to build an eval set from a smoke slice")

    rng = np.random.default_rng(seed)
    per_file: dict[str, pd.DataFrame] = {}
    file_meta: dict[str, dict[str, Any]] = {}
    slice_label_counts: dict[str, dict[str, int]] = {}
    feature_columns: list[str] = []

    for entry in slice_manifest["files"]:
        csv_path = slice_dir / entry["slice_csv"]
        log.info("loading %s", csv_path.name)
        clean, audit = clean_slice_frame(csv_path)
        clean["file"] = entry["file"]

        # chunk provenance: survivors stay grouped by chunk in order, so
        # cumulative rows_kept gives exact byte-range boundaries.
        bounds = np.concatenate(
            [[0], np.cumsum([c["rows_kept"] for c in entry["chunks"]])]
        )
        chunk_index = np.searchsorted(
            bounds[1:], clean["row_index"].to_numpy(), side="right"
        )
        clean["chunk_index"] = chunk_index.astype(int)
        chunk_starts = [c["byte_start"] for c in entry["chunks"]]
        chunk_ends = [c["byte_end"] for c in entry["chunks"]]
        clean["byte_start"] = [
            int(chunk_starts[i]) for i in clean["chunk_index"]
        ]
        clean["byte_end"] = [
            int(chunk_ends[i]) for i in clean["chunk_index"]
        ]

        # columns needed later but not model features
        frame = pd.read_csv(
            csv_path, encoding="cp1252", low_memory=False,
            usecols=lambda c: normalize_name(c)
            in {"timestamp", "dstport", "protocol", "label"},
        )
        frame.columns = [str(c).strip() for c in frame.columns]
        renamed, _, _ = cic2018.rename_frame(frame)
        ts_col = next(
            (c for c in renamed.columns if normalize_name(c) == "timestamp"),
            None,
        )
        dst_col = next(
            (c for c in renamed.columns if normalize_name(c) == "destinationport"),
            None,
        )
        proto_col = next(
            (c for c in renamed.columns if normalize_name(c) == "protocol"),
            None,
        )
        valid_idx = clean["row_index"].to_numpy()
        clean["_timestamp_raw"] = (
            renamed[ts_col].iloc[valid_idx].to_numpy()
            if ts_col is not None else [None] * len(clean)
        )
        clean["dst_port"] = (
            pd.to_numeric(renamed[dst_col], errors="coerce")
            .iloc[valid_idx].to_numpy()
            if dst_col is not None else [np.nan] * len(clean)
        )
        clean["protocol"] = (
            pd.to_numeric(renamed[proto_col], errors="coerce")
            .iloc[valid_idx].to_numpy()
            if proto_col is not None else [np.nan] * len(clean)
        )
        # file-order timestamp fallback base: earliest parseable timestamp
        parsed = pd.to_datetime(
            pd.Series(clean["_timestamp_raw"]).astype("string"),
            dayfirst=True, utc=True, errors="coerce", format="mixed",
        )
        fallback = (
            parsed.min().isoformat()
            if parsed.notna().any() else "2018-01-01T00:00:00+00:00"
        )
        clean["_ts_fallback"] = fallback

        per_file[entry["file"]] = clean
        file_meta[entry["file"]] = {
            "slice_csv": entry["slice_csv"],
            "source_key": entry["source_key"],
            "size_bytes": entry["size_bytes"],
            "bytes_downloaded": entry["bytes_downloaded"],
            "byte_ranges": [
                {"byte_start": c["byte_start"], "byte_end": c["byte_end"],
                 "rows_kept": c.get("rows_kept")}
                for c in entry["chunks"]
            ],
            "has_src_ip": audit["has_src_ip"],
            "has_dst_ip": audit["has_dst_ip"],
            "has_timestamp": audit["has_timestamp"],
            **{k: audit[k] for k in ("rows_in", "rows_clean", "rows_dropped")},
        }
        slice_label_counts[entry["file"]] = {
            str(k): int(v) for k, v in entry["label_counts"].items()
        }
        for col in audit["produced_columns"]:
            if col not in feature_columns:
                feature_columns.append(col)

    sampled = sample_eval_rows(per_file, slice_label_counts, rng)
    n = len(sampled)
    counters = np.arange(n, dtype=np.int64)
    src_ips, dst_ips = assign_endpoints(counters)
    sampled["src_ip"] = src_ips
    sampled["dst_ip"] = dst_ips

    run_dir = out_root / run_id
    (run_dir / "smoke").mkdir(parents=True, exist_ok=True)

    manifest_rows = []
    events_path = run_dir / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as fh:
        for position, (_idx, row) in enumerate(sampled.iterrows()):
            event_id = f"eval-{run_id}-{position}"
            payload = row_to_event_payload(
                row,
                file_name=str(row["file"]),
                event_id=event_id,
                timestamp_fallback=str(row["_ts_fallback"]),
                feature_columns=feature_columns,
            )
            fh.write(json.dumps(payload, separators=(",", ":")) + "\n")
            manifest_rows.append({
                "event_id": event_id,
                "file": str(row["file"]),
                "row_index": int(row["row_index"]),
                "original_label": str(row["raw_label"]),
                "mapped_family": str(row["mapped_family"]),
                "label_quality_risk": bool(row["label_quality_risk"]),
                "chunk_index": int(row["chunk_index"]),
                "byte_start": int(row["byte_start"]),
                "byte_end": int(row["byte_end"]),
            })

    manifest_df = pd.DataFrame(manifest_rows)
    manifest_csv = run_dir / "manifest.csv"
    manifest_df.to_csv(manifest_csv, index=False)
    manifest_sha = hashlib.sha256(
        manifest_csv.read_bytes()
    ).hexdigest()

    # ---- smoke set: seeded stratified subset of the eval rows ------------
    smoke = _stratified_subset(sampled, SMOKE_ROWS, rng)
    smoke = smoke.sample(frac=1.0, random_state=int(rng.integers(2**31)))
    smoke = smoke.reset_index(drop=True)
    smoke_counters = np.arange(len(smoke), dtype=np.int64)
    smoke_src, smoke_dst = assign_endpoints(smoke_counters)
    smoke = smoke.copy()
    smoke["src_ip"] = smoke_src
    smoke["dst_ip"] = smoke_dst
    smoke_dir = run_dir / "smoke"
    smoke_events = smoke_dir / "events.jsonl"
    smoke_manifest_rows = []
    with smoke_events.open("w", encoding="utf-8") as fh:
        for position, (_idx, row) in enumerate(smoke.iterrows()):
            event_id = f"eval-{run_id}-smoke-{position}"
            payload = row_to_event_payload(
                row,
                file_name=str(row["file"]),
                event_id=event_id,
                timestamp_fallback=str(row["_ts_fallback"]),
                feature_columns=feature_columns,
            )
            fh.write(json.dumps(payload, separators=(",", ":")) + "\n")
            smoke_manifest_rows.append({
                "event_id": event_id,
                "file": str(row["file"]),
                "row_index": int(row["row_index"]),
                "original_label": str(row["raw_label"]),
                "mapped_family": str(row["mapped_family"]),
                "label_quality_risk": bool(row["label_quality_risk"]),
                "chunk_index": int(row["chunk_index"]),
                "byte_start": int(row["byte_start"]),
                "byte_end": int(row["byte_end"]),
            })
    smoke_manifest_df = pd.DataFrame(smoke_manifest_rows)
    smoke_manifest_csv = smoke_dir / "manifest.csv"
    smoke_manifest_df.to_csv(smoke_manifest_csv, index=False)
    smoke_sha = hashlib.sha256(smoke_manifest_csv.read_bytes()).hexdigest()

    label_counts = (
        manifest_df["original_label"].value_counts().to_dict()
    )
    manifest = {
        "schema_version": 1,
        "run_id": run_id,
        "seed": seed,
        "mode": "no-history",
        "mode_note": NO_HISTORY_NOTE,
        "sampling_note": SAMPLING_NOTE,
        "caps": {
            "benign": BENIGN_CAP,
            "attack_per_label": ATTACK_LABEL_CAP,
            "total": TOTAL_CAP,
            "smoke": SMOKE_ROWS,
        },
        "totals": {
            "events": int(len(manifest_df)),
            "benign": int((manifest_df["mapped_family"] == "Benign").sum()),
            "attack": int((manifest_df["mapped_family"] != "Benign").sum()),
            "smoke_events": int(len(smoke_manifest_df)),
        },
        "label_counts": {str(k): int(v) for k, v in label_counts.items()},
        "files": file_meta,
        "slice_manifest": "manifest.json",
        "manifest_csv_sha256": manifest_sha,
        "smoke_manifest_csv_sha256": smoke_sha,
        "synthetic_ip_ranges": {
            "source": "10.250.0.0/16", "destination": "10.251.0.0/16",
            "note": "counter-derived, never label-derived",
        },
    }
    (run_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    (run_dir / "status.json").write_text(json.dumps({
        "run_id": run_id,
        "state": "built",
        "total_events": int(len(manifest_df)),
        "sent": 0,
        "smoke_total_events": int(len(smoke_manifest_df)),
        "smoke_sent": 0,
        "mode": "no-history",
    }, indent=2), encoding="utf-8")
    log.info(
        "wrote %s: %d events (%d benign / %d attack), smoke %d",
        run_dir, len(manifest_df),
        manifest["totals"]["benign"], manifest["totals"]["attack"],
        len(smoke_manifest_df),
    )
    return manifest


def _stratified_subset(
    frame: pd.DataFrame, n: int, rng: np.random.Generator
) -> pd.DataFrame:
    """Proportional-per-label seeded subset of the sampled rows."""
    if len(frame) <= n:
        return frame.sample(frac=1.0, random_state=int(rng.integers(2**31)))
    counts = frame["raw_label"].value_counts()
    total = len(frame)
    exact = {label: n * count / total for label, count in counts.items()}
    quota = {label: int(np.floor(v)) for label, v in exact.items()}
    remainder = n - sum(quota.values())
    order = sorted(
        counts.index,
        key=lambda label: (exact[label] - quota[label], label),
        reverse=True,
    )
    for label in order[: max(0, remainder)]:
        quota[label] += 1
    parts = []
    for label, take in quota.items():
        pool = frame[frame["raw_label"] == label]
        parts.append(
            pool.sample(
                n=min(take, len(pool)),
                random_state=int(rng.integers(2**31)),
            )
        )
    return pd.concat(parts, ignore_index=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slice-dir", default="",
                        help="subdirectory of CIC2018_DIR (must NOT be smoke)")
    parser.add_argument("--run-id", default=None,
                        help="run id (default: timestamped)")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--out-root", type=Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    slice_root = Path(os.environ.get("CIC2018_DIR", str(DEFAULT_SLICE_DIR)))
    if args.slice_dir:
        slice_root = slice_root / args.slice_dir
    run_id = args.run_id or pd.Timestamp.now().strftime("cic2018-%Y%m%d-%H%M%S")
    manifest = build_run(slice_root, run_id, args.seed, args.out_root)
    print(json.dumps({
        "run_id": run_id,
        "events": manifest["totals"]["events"],
        "label_counts": manifest["label_counts"],
        "manifest_csv_sha256": manifest["manifest_csv_sha256"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
