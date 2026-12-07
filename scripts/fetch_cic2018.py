"""Download a small reproducible slice of CSE-CIC-IDS2018 for external validation.

Bucket ``cse-cic-ids2018`` (region ``ca-central-1``) allows anonymous access.
The AWS CLI is not required: boto3 with an unsigned (anonymous) config is used.

What it does
------------
1. Lists ``Processed Traffic Data for ML Algorithms/`` and prints object sizes.
2. Probes every CSV with a small header fetch plus one ranged sample and reads
   the ``Label`` column to learn what attacks each file contains (selection is
   by measured content, not by file name).
3. Picks up to ``--max-files`` files, preferring coverage of different attack
   families.
4. For each chosen file downloads ranged chunks of ``--chunk-mb`` from fixed
   fractional positions (start, 1/3, 2/3, near end), with retries and resume of
   partial part files.
5. Repairs partial first/last lines, prepends the file header, drops repeated
   header rows and exact duplicate rows, and writes one combined CSV per file
   plus a JSON manifest recording the exact byte ranges (reproducibility) and
   per-chunk kept-row counts (needed for chunk-local window features).

Output goes to ``$CIC2018_DIR`` (default ``C:\\datasets\\cic2018``), which must
live outside OneDrive. Raw data is never committed.

Usage::

    python scripts/fetch_cic2018.py --list-only          # sizes only
    python scripts/fetch_cic2018.py --smoke              # tiny slice, smoke/
    python scripts/fetch_cic2018.py                      # real slice
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import sys
import time
from pathlib import Path

import boto3
import pandas as pd
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from detector.features import map_family, normalize_name  # noqa: E402

BUCKET = "cse-cic-ids2018"
REGION = "ca-central-1"
PREFIX = "Processed Traffic Data for ML Algorithms/"
DEFAULT_DIR = Path(r"C:\datasets\cic2018")
HEADER_BYTES = 64 * 1024          # enough for the full ~80-column header line
PROBE_SAMPLE_BYTES = 512 * 1024  # one ranged label sample per probe position
PROBE_POSITIONS = (0.25, 0.5, 0.75)  # attacks are time-localized; one sample is not enough
MAX_DOWNLOAD_BYTES = 1024**3      # hard budget guard
CHUNK_TAG = "__cic2018_chunk__"

log = logging.getLogger("fetch_cic2018")


def dataset_dir() -> Path:
    return Path(os.environ.get("CIC2018_DIR", str(DEFAULT_DIR)))


def s3_client():
    return boto3.client(
        "s3",
        region_name=REGION,
        config=Config(signature_version=UNSIGNED, retries={"max_attempts": 5}),
    )


def list_objects(client) -> list[dict]:
    objects: list[dict] = []
    paginator = client.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=BUCKET, Prefix=PREFIX):
        for obj in page.get("Contents", []):
            if obj["Key"].lower().endswith(".csv"):
                objects.append({"key": obj["Key"], "size": int(obj["Size"])})
    return sorted(objects, key=lambda item: item["key"])


def get_range(client, key: str, start: int, end: int) -> bytes:
    """GET bytes [start, end] inclusive with retries."""
    last_error: Exception | None = None
    for attempt in range(6):
        try:
            response = client.get_object(
                Bucket=BUCKET, Key=key, Range=f"bytes={start}-{end}"
            )
            return response["Body"].read()
        except (ClientError, BotoCoreError) as exc:
            last_error = exc
            time.sleep(min(2**attempt, 30))
    raise RuntimeError(f"range GET failed for {key} {start}-{end}: {last_error}")


def fetch_header(client, key: str) -> tuple[str, list[str]]:
    """Return (header_line, column_names) from the first bytes of the file."""
    data = get_range(client, key, 0, HEADER_BYTES - 1)
    while b"\n" not in data and len(data) < 8 * HEADER_BYTES:
        data += get_range(client, key, len(data), len(data) + HEADER_BYTES - 1)
    text = data.decode("cp1252", errors="replace")
    first_line = text.split("\n", 1)[0].rstrip("\r")
    columns = [column.strip() for column in first_line.split(",")]
    return first_line, columns


def _label_counts_from_text(text: str, label_index: int | None) -> dict[str, int]:
    lines = text.split("\n")
    # The sample starts/ends mid-line: drop the partial first and last lines.
    body = lines[1:-1] if len(lines) > 2 else []
    counts: dict[str, int] = {}
    if label_index is None:
        return counts
    for line in body:
        parts = line.split(",")
        if len(parts) > label_index:
            label = parts[label_index].strip().strip('"')
            # 'Label' is a repeated header row, not an attack class.
            if label and label.lower() != "label":
                counts[label] = counts.get(label, 0) + 1
    return counts


def probe_labels(client, key: str, size: int) -> dict:
    """Ranged samples at several positions: label counts + family coverage."""
    header_line, columns = fetch_header(client, key)
    label_index = next(
        (i for i, c in enumerate(columns) if normalize_name(c) == "label"), None
    )
    counts: dict[str, int] = {}
    sample_offsets: list[int] = []
    for fraction in PROBE_POSITIONS:
        offset = max(
            0, min(int(size * fraction), size - PROBE_SAMPLE_BYTES)
        )
        end = min(size - 1, offset + PROBE_SAMPLE_BYTES - 1)
        sample = get_range(client, key, offset, end)
        sample_offsets.append(offset)
        text = sample.decode("cp1252", errors="replace")
        for label, count in _label_counts_from_text(
            text, label_index
        ).items():
            counts[label] = counts.get(label, 0) + count
    families = {
        map_family(label) for label in counts if map_family(label) != "Benign"
    }
    return {
        "key": key,
        "size": size,
        "offsets": sample_offsets,
        "label_counts": counts,
        "attack_families": sorted(families),
        "has_src_ip": any(
            normalize_name(c) in {"srcip", "sourceip"} for c in columns
        ),
        "has_dst_ip": any(
            normalize_name(c) in {"dstip", "destinationip"} for c in columns
        ),
        "has_timestamp": any(
            normalize_name(c) == "timestamp" for c in columns
        ),
        "n_columns": len(columns),
    }


def chunk_positions(size: int, chunk_bytes: int, smoke: bool) -> list[int]:
    if smoke:
        return sorted({0, max(0, size // 2)})
    positions = [0, size // 3, (2 * size) // 3, max(0, size - chunk_bytes)]
    seen: list[int] = []
    for pos in positions:
        if pos not in seen:
            seen.append(pos)
    return seen


def download_chunk(
    client,
    key: str,
    start: int,
    end: int,
    part_dir: Path,
    tag: str,
    max_attempts: int = 30,
) -> Path:
    """Download bytes [start, end] inclusive with resume; returns part path."""
    want = end - start + 1
    part = part_dir / f"{tag}.part"
    have = part.stat().st_size if part.exists() else 0
    if have > want:
        part.unlink()
        have = 0
    attempts = 0
    while have < want:
        attempts += 1
        if attempts > max_attempts:
            raise RuntimeError(f"chunk {tag} exceeded {max_attempts} attempts")
        try:
            response = client.get_object(
                Bucket=BUCKET, Key=key,
                Range=f"bytes={start + have}-{end}",
            )
            body = response["Body"]
            with part.open("ab") as stream:
                while True:
                    block = body.read(1 << 20)
                    if not block:
                        break
                    stream.write(block)
            body.close()
        except (ClientError, BotoCoreError) as exc:
            log.warning("chunk %s resume at %d after error: %s", tag, have, exc)
            time.sleep(min(2 ** min(attempts, 6), 30))
        have = part.stat().st_size if part.exists() else 0
    if part.stat().st_size != want:
        raise RuntimeError(
            f"chunk {tag} incomplete: {part.stat().st_size} != {want}"
        )
    return part


def repair_chunk(text: str, header_line: str, is_first_chunk: bool) -> str:
    """Return CSV text for one chunk: header + whole lines only.

    ``text.split('\\n')`` always yields a trailing element: '' when the chunk
    ends on a newline boundary, or a partial line otherwise. Dropping the last
    element is correct in both cases. The first element is the file header
    (offset 0) or a partial line (any other offset); both are dropped and the
    real header is prepended once.
    """
    lines = text.split("\n")
    lines = lines[:-1]  # drop trailing '' or partial last line
    if lines:
        lines = lines[1:]  # drop header (offset 0) or partial first line
    return header_line + "\n" + "\n".join(lines) + ("\n" if lines else "")


def drop_repeated_header_rows(
    frame: pd.DataFrame, label_column: str, numeric_probe_columns: list[str]
) -> pd.Series:
    """Boolean mask (True = repeated header row) for ranged-chunk concatenation.

    A repeated header row has ``Label == 'Label'`` or a non-numeric non-empty
    value in a numeric probe column.
    """
    label_values = frame[label_column].astype("string").str.strip()
    header_mask = (label_values.str.lower() == "label").fillna(False)
    for column in numeric_probe_columns:
        if column not in frame.columns:
            continue
        parsed = pd.to_numeric(frame[column], errors="coerce")
        non_empty = (
            frame[column].astype("string").str.strip().ne("").fillna(False)
        )
        header_mask |= (parsed.isna() & non_empty)
    return header_mask


def process_file(
    client,
    probe: dict,
    out_dir: Path,
    chunk_bytes: int,
    smoke: bool,
) -> dict:
    key = probe["key"]
    size = probe["size"]
    safe = Path(key).stem.replace(" ", "_")
    header_line, columns = fetch_header(client, key)
    label_column = next(
        (c for c in columns if normalize_name(c) == "label"), "Label"
    )
    # numeric columns used for the repeated-header-row check
    numeric_probe_columns = [
        c for c in columns
        if normalize_name(c)
        in {
            "flowduration", "totalfwdpackets", "totalbackwardpackets",
            "totallengthoffwdpackets", "destinationport",
        }
    ][:3]

    positions = chunk_positions(size, chunk_bytes, smoke)
    part_dir = out_dir / "_parts" / safe
    part_dir.mkdir(parents=True, exist_ok=True)
    frames = []
    chunk_records = []
    bytes_downloaded = 0
    for index, start in enumerate(positions):
        end = min(size - 1, start + chunk_bytes - 1)
        want = end - start + 1
        part = download_chunk(
            client, key, start, end, part_dir, f"c{index}"
        )
        bytes_downloaded += want
        text = part.read_bytes().decode("cp1252", errors="replace")
        repaired = repair_chunk(text, header_line, is_first_chunk=(start == 0))
        frame = pd.read_csv(
            io.StringIO(repaired), encoding="cp1252", low_memory=False,
            on_bad_lines="skip",
        )
        frame.columns = [str(c).strip() for c in frame.columns]
        frame[CHUNK_TAG] = index
        frames.append(frame)
        chunk_records.append({
            "index": index,
            "byte_start": start,
            "byte_end": end,
            "bytes": want,
            "rows_parsed": len(frame),
        })
        part.unlink(missing_ok=True)

    combined = pd.concat(frames, ignore_index=True)
    header_mask = drop_repeated_header_rows(
        combined, label_column, numeric_probe_columns
    )
    combined = combined.loc[~header_mask]

    rows_before_dedup = len(combined)
    combined = combined.drop_duplicates(keep="first")
    rows_dropped_dupes = rows_before_dedup - len(combined)

    kept_per_chunk = (
        combined[CHUNK_TAG].value_counts().sort_index().to_dict()
    )
    for record in chunk_records:
        record["rows_kept"] = int(kept_per_chunk.get(record["index"], 0))
    combined = combined.drop(columns=[CHUNK_TAG])

    out_csv = out_dir / f"slice_{safe}.csv"
    combined.to_csv(out_csv, index=False, encoding="cp1252")

    label_counts = (
        combined[label_column].astype("string").str.strip().value_counts()
        .to_dict()
    )
    report = {
        "file": safe,
        "source_key": key,
        "size_bytes": size,
        "bytes_downloaded": bytes_downloaded,
        "positions": positions,
        "chunk_bytes_requested": chunk_bytes,
        "chunks": chunk_records,
        "rows_parsed": int(sum(c["rows_parsed"] for c in chunk_records)),
        "header_rows_dropped": int(header_mask.sum()),
        "duplicate_rows_dropped": int(rows_dropped_dupes),
        "rows_kept": int(len(combined)),
        "label_counts": {str(k): int(v) for k, v in label_counts.items()},
        "attack_families": sorted({
            map_family(label) for label in label_counts
            if map_family(label) != "Benign"
        }),
        "has_src_ip": probe["has_src_ip"],
        "has_dst_ip": probe["has_dst_ip"],
        "has_timestamp": probe["has_timestamp"],
        "columns": columns,
        "slice_csv": out_csv.name,
        "smoke": smoke,
    }
    return report


def select_files(probes: list[dict], max_files: int) -> list[dict]:
    """Pick up to max_files attack-containing files covering distinct families.

    Greedy maximum-coverage: each pick must add at least one attack family not
    already covered while coverage is still incomplete; remaining slots are
    filled by attack-row count. Files are never picked by name alone — the
    caller probed their Label columns first.
    """
    candidates = [
        p for p in probes
        if any(map_family(label) != "Benign" for label in p["label_counts"])
    ]

    def attack_rows(probe: dict) -> int:
        return sum(
            count for label, count in probe["label_counts"].items()
            if map_family(label) != "Benign"
        )

    candidates.sort(key=lambda p: (-len(p["attack_families"]), -attack_rows(p), p["size"]))
    chosen: list[dict] = []
    covered: set[str] = set()
    remaining = list(candidates)
    # Phase 1: maximize family coverage.
    while remaining and len(chosen) < max_files:
        best = max(
            remaining,
            key=lambda p: (
                len(set(p["attack_families"]) - covered),
                len(p["attack_families"]),
                attack_rows(p),
                -p["size"],
            ),
        )
        marginal = set(best["attack_families"]) - covered
        if chosen and not marginal and covered:
            break
        chosen.append(best)
        covered.update(best["attack_families"])
        remaining.remove(best)
    # Phase 2: fill leftover slots with the largest remaining attack files.
    if len(chosen) < max_files:
        remaining.sort(key=lambda p: (-attack_rows(p), p["size"]))
        for probe in remaining:
            if len(chosen) >= max_files:
                break
            chosen.append(probe)
    return chosen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-only", action="store_true",
                        help="List objects with sizes and exit")
    parser.add_argument("--smoke", action="store_true",
                        help="Tiny slice (2 x ~4MB chunks per file) into smoke/")
    parser.add_argument("--max-files", type=int, default=3)
    parser.add_argument("--chunk-mb", type=float, default=40.0)
    parser.add_argument("--probe-only", action="store_true",
                        help="Probe labels and print selection, download nothing")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    out_dir = dataset_dir()
    if args.smoke:
        out_dir = out_dir / "smoke"
    out_dir.mkdir(parents=True, exist_ok=True)

    client = s3_client()
    objects = list_objects(client)
    print(f"{len(objects)} CSV objects under s3://{BUCKET}/{PREFIX}")
    total = 0
    for obj in objects:
        total += obj["size"]
        print(f"  {obj['size']:>12,}  {obj['key']}")
    print(f"  {'':>12}  total {total:,} bytes")
    if args.list_only:
        return 0

    chunk_bytes = int(args.chunk_mb * 1024 * 1024)
    if args.smoke:
        chunk_bytes = 4 * 1024 * 1024

    probes = []
    for obj in objects:
        try:
            probe = probe_labels(client, obj["key"], obj["size"])
        except Exception as exc:  # noqa: BLE001 - report and continue
            log.error("probe failed for %s: %s", obj["key"], exc)
            continue
        probes.append(probe)
        top = sorted(
            probe["label_counts"].items(), key=lambda kv: -kv[1]
        )[:6]
        print(
            f"probe {Path(obj['key']).name}: {probe['size']:,}B "
            f"families={probe['attack_families']} top_labels={top} "
            f"src_ip={probe['has_src_ip']} dst_ip={probe['has_dst_ip']} "
            f"ts={probe['has_timestamp']}"
        )
    chosen = select_files(probes, args.max_files)
    print("selected:", [Path(p["key"]).name for p in chosen])
    if args.probe_only:
        return 0

    reports = []
    for probe in chosen:
        report = process_file(client, probe, out_dir, chunk_bytes, args.smoke)
        reports.append(report)
        print(
            f"file {report['file']}: downloaded={report['bytes_downloaded']:,}B "
            f"rows_kept={report['rows_kept']:,} "
            f"labels={report['label_counts']} "
            f"src_ip={report['has_src_ip']} dst_ip={report['has_dst_ip']} "
            f"ts={report['has_timestamp']}"
        )

    manifest = {
        "bucket": BUCKET,
        "region": REGION,
        "prefix": PREFIX,
        "smoke": args.smoke,
        "chunk_bytes_requested": chunk_bytes,
        "max_download_bytes_guard": MAX_DOWNLOAD_BYTES,
        "files": reports,
    }
    manifest_path = out_dir / (
        "manifest_smoke.json" if args.smoke else "manifest.json"
    )
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"manifest -> {manifest_path}")
    total_downloaded = sum(r["bytes_downloaded"] for r in reports)
    print(f"total downloaded: {total_downloaded:,} bytes")
    if total_downloaded > MAX_DOWNLOAD_BYTES:
        print("WARNING: download exceeded 1 GiB budget guard", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
