"""CIC-IDS-2018 -> canonical schema mapping for external validation.

CSE-CIC-IDS2018 "Processed Traffic Data for ML Algorithms" CSVs use a
different (shorter) column naming scheme than the CICIDS2017
``TrafficLabelling`` files the detector was trained on, and most files omit
Src/Dst IP and port columns entirely. This module owns the explicit mapping
table, label mapping, and chunk-local window-feature helper. It never fills
missing features with zeros: unavailable model inputs stay NaN so the
preprocessor's median imputer handles them exactly as serving does, and the
evaluator reports how many selected features were actually available.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from detector.features import (
    ALL_DEST_WINDOW_FEATURE_NAMES,
    ALL_WINDOW_FEATURE_NAMES,
    compute_past_destination_window_features,
    compute_past_source_window_features,
    map_family,
    normalize_name,
    normalize_raw_label,
    parse_flow_timestamps,
)

# ---------------------------------------------------------------------------
# Column mapping: CIC-IDS-2018 name -> canonical snake_case feature name.
# Canonical names match the CICIDS2017 ``make_features`` output names, i.e.
# the ``feature_names`` stored in the model bundle.
# ---------------------------------------------------------------------------

CIC2018_TO_CANONICAL: dict[str, str] = {
    # identity / metadata (not model features unless noted)
    "Dst Port": "destination_port",
    "Protocol": "protocol",
    "Timestamp": "timestamp",
    # 2017-style names that appear verbatim in the 84-column Tuesday schema
    "Flow ID": "flow_id",
    "Src IP": "source_ip",
    "Src Port": "source_port",
    "Dst IP": "destination_ip",
    # packet / byte totals
    "Tot Fwd Pkts": "total_fwd_packets",
    "Tot Bwd Pkts": "total_backward_packets",
    "TotLen Fwd Pkts": "total_length_of_fwd_packets",
    "TotLen Bwd Pkts": "total_length_of_bwd_packets",
    # forward packet lengths
    "Fwd Pkt Len Max": "fwd_packet_length_max",
    "Fwd Pkt Len Min": "fwd_packet_length_min",
    "Fwd Pkt Len Mean": "fwd_packet_length_mean",
    "Fwd Pkt Len Std": "fwd_packet_length_std",
    # backward packet lengths
    "Bwd Pkt Len Max": "bwd_packet_length_max",
    "Bwd Pkt Len Min": "bwd_packet_length_min",
    "Bwd Pkt Len Mean": "bwd_packet_length_mean",
    "Bwd Pkt Len Std": "bwd_packet_length_std",
    # flow rates and IAT
    "Flow Byts/s": "flow_bytes_s",
    "Flow Pkts/s": "flow_packets_s",
    "Flow IAT Mean": "flow_iat_mean",
    "Flow IAT Std": "flow_iat_std",
    "Flow IAT Max": "flow_iat_max",
    "Flow IAT Min": "flow_iat_min",
    "Fwd IAT Tot": "fwd_iat_total",
    "Fwd IAT Mean": "fwd_iat_mean",
    "Fwd IAT Std": "fwd_iat_std",
    "Fwd IAT Max": "fwd_iat_max",
    "Fwd IAT Min": "fwd_iat_min",
    "Bwd IAT Tot": "bwd_iat_total",
    "Bwd IAT Mean": "bwd_iat_mean",
    "Bwd IAT Std": "bwd_iat_std",
    "Bwd IAT Max": "bwd_iat_max",
    "Bwd IAT Min": "bwd_iat_min",
    # flag counts (forward/backward PSH/URG are per-direction flag totals)
    "Fwd PSH Flags": "fwd_psh_flags",
    "Bwd PSH Flags": "bwd_psh_flags",
    "Fwd URG Flags": "fwd_urg_flags",
    "Bwd URG Flags": "bwd_urg_flags",
    "FIN Flag Cnt": "fin_flag_count",
    "SYN Flag Cnt": "syn_flag_count",
    "RST Flag Cnt": "rst_flag_count",
    "PSH Flag Cnt": "psh_flag_count",
    "ACK Flag Cnt": "ack_flag_count",
    "URG Flag Cnt": "urg_flag_count",
    "CWE Flag Count": "cwe_flag_count",
    "ECE Flag Cnt": "ece_flag_count",
    # header lengths and per-direction rates
    "Fwd Header Len": "fwd_header_length",
    "Bwd Header Len": "bwd_header_length",
    "Fwd Pkts/s": "fwd_packets_s",
    "Bwd Pkts/s": "bwd_packets_s",
    # packet length stats
    "Pkt Len Min": "min_packet_length",
    "Pkt Len Max": "max_packet_length",
    "Pkt Len Mean": "packet_length_mean",
    "Pkt Len Std": "packet_length_std",
    "Pkt Len Var": "packet_length_variance",
    # ratios and averages
    "Down/Up Ratio": "down_up_ratio",
    "Pkt Size Avg": "average_packet_size",
    "Fwd Seg Size Avg": "avg_fwd_segment_size",
    "Bwd Seg Size Avg": "avg_bwd_segment_size",
    # bulk statistics
    "Fwd Byts/b Avg": "fwd_avg_bytes_bulk",
    "Fwd Pkts/b Avg": "fwd_avg_packets_bulk",
    "Fwd Blk Rate Avg": "fwd_avg_bulk_rate",
    "Bwd Byts/b Avg": "bwd_avg_bytes_bulk",
    "Bwd Pkts/b Avg": "bwd_avg_packets_bulk",
    "Bwd Blk Rate Avg": "bwd_avg_bulk_rate",
    # subflows
    "Subflow Fwd Pkts": "subflow_fwd_packets",
    "Subflow Fwd Byts": "subflow_fwd_bytes",
    "Subflow Bwd Pkts": "subflow_bwd_packets",
    "Subflow Bwd Byts": "subflow_bwd_bytes",
    # TCP window / segment stats
    "Init Fwd Win Byts": "init_win_bytes_forward",
    "Init Bwd Win Byts": "init_win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
    "Active Mean": "active_mean",
    "Active Std": "active_std",
    "Active Max": "active_max",
    "Active Min": "active_min",
    "Idle Mean": "idle_mean",
    "Idle Std": "idle_std",
    "Idle Max": "idle_max",
    "Idle Min": "idle_min",
    # duration is needed by window metadata; canonical name mirrors serving
    "Flow Duration": "flow_duration",
}

# Columns that are metadata, never model features.
METADATA_COLUMNS = {"timestamp", "source_ip", "destination_ip",
                    "source_port", "destination_port", "flow_id", "label"}

# Explicit CIC-IDS-2018 label -> model family table. Anything not listed falls
# back to ``detector.features.map_family`` and is flagged ``implicit``.
CIC2018_LABEL_FAMILIES: dict[str, str] = {
    "Benign": "Benign",
    # DoS/DDoS
    "DoS attacks-Hulk": "DoS/DDoS",
    "DoS attacks-GoldenEye": "DoS/DDoS",
    "DoS attacks-slowloris": "DoS/DDoS",
    "DoS attacks-Slowhttptest": "DoS/DDoS",
    "DDoS attacks-LOIC-HTTP": "DoS/DDoS",
    "DDoS attacks-LOIC-UDP": "DoS/DDoS",
    "DDoS attacks-HOIC": "DoS/DDoS",
    # BruteForce (label-quality risks flagged by the caller)
    "FTP-BruteForce": "BruteForce",
    "SSH-Bruteforce": "BruteForce",
    # WebAttack
    "Web Attack - Brute Force": "WebAttack",
    "Web Attack - XSS": "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
    # Recon / Botnet / Infiltration
    "Bot": "Botnet",
    "Infilteration": "Infiltration",
    # Spellings actually observed in the Wednesday-21-02-2018 slice
    # ("DDOS attack-*" rather than "DDoS attacks-*").
    "DDOS attack-HOIC": "DoS/DDoS",
    "DDOS attack-LOIC-UDP": "DoS/DDoS",
    "DDOS attack-LOIC-HTTP": "DoS/DDoS",
}

# Normalized lookup so case/whitespace variants still hit the explicit table.
_LABEL_FAMILY_LOOKUP = {
    normalize_name(key): family
    for key, family in CIC2018_LABEL_FAMILIES.items()
}

# Labels reported to contain mostly SYN/RST traffic in this dataset; excluded
# from the pass gate (see docs/external_validation.md). Matching is on the
# normalized label because spellings differ across files
# ("FTP-BruteForce", "DoS attacks-Slowhttptest", ...).
LABEL_QUALITY_RISKS = {"FTP-BruteForce", "DoS-SlowHTTPTest"}
LABEL_QUALITY_RISK_PATTERNS = ("ftpbruteforce", "slowhttptest")


def is_label_quality_risk(raw_label: object) -> bool:
    """True when the raw 2018 label is a known label-quality risk."""
    compact = normalize_name(normalize_raw_label(raw_label))
    return any(pattern in compact for pattern in LABEL_QUALITY_RISK_PATTERNS)

WINDOW_HISTORY_SECONDS = 300  # largest window scale; first N seconds per
# contiguous chunk have incomplete history and are excluded from headlines.


def cic2018_column_names(
    columns: list[object],
) -> tuple[dict[str, str], list[str]]:
    """Map raw 2018 column names (any spacing) to canonical names.

    Returns ``({actual_column_label: canonical_name}, unmapped_labels)``.
    """
    lookup = {normalize_name(raw): raw for raw in CIC2018_TO_CANONICAL}
    mapping: dict[str, str] = {}
    unmapped: list[str] = []
    for column in columns:
        canonical = CIC2018_TO_CANONICAL.get(str(column).strip())
        if canonical is None:
            canonical = CIC2018_TO_CANONICAL.get(
                lookup.get(normalize_name(column), ""), None
            )
        if canonical is None:
            unmapped.append(str(column))
        else:
            mapping[str(column)] = canonical
    return mapping, unmapped


def rename_frame(frame: pd.DataFrame) -> tuple[pd.DataFrame, list[str], list[str]]:
    """Return (renamed_frame, mapped_raw_names, unmapped_raw_names)."""
    mapping, unmapped = cic2018_column_names(list(frame.columns))
    renamed = frame.rename(columns=mapping)
    return renamed, list(mapping), unmapped


def map_cic2018_label(raw: object) -> dict[str, Any]:
    """Map one CIC-IDS-2018 label to a model family.

    Returns ``{raw, normalized, family, explicit}`` where ``explicit`` is True
    when the label appears in ``CIC2018_LABEL_FAMILIES`` and False when the
    shared ``map_family`` fallback decided (reported as 'does not map').
    """
    normalized = normalize_raw_label(raw)
    family = _LABEL_FAMILY_LOOKUP.get(normalize_name(normalized))
    if family is not None:
        return {
            "raw": str(raw), "normalized": normalized,
            "family": family, "explicit": True,
        }
    return {
        "raw": str(raw), "normalized": normalized,
        "family": map_family(normalized), "explicit": False,
    }


def feature_availability(
    bundle_feature_names: list[str],
    produced_columns: list[str],
) -> dict[str, Any]:
    """Report which model input features the 2018 slice can actually supply.

    Missing features are NOT zero-filled; they stay absent so the preprocessor
    imputes them exactly as it would for a serving event lacking fields.
    """
    produced = {normalize_name(name) for name in produced_columns}
    available = [
        name for name in bundle_feature_names
        if normalize_name(name) in produced
    ]
    missing = [
        name for name in bundle_feature_names
        if normalize_name(name) not in produced
    ]
    return {
        "n_model_features": len(bundle_feature_names),
        "n_available": len(available),
        "available": available,
        "missing": missing,
        "coverage": len(available) / max(1, len(bundle_feature_names)),
    }


def selected_feature_availability(
    selected_feature_names: list[str],
    produced_columns: list[str],
) -> dict[str, Any]:
    """Availability restricted to the preprocessor's selected features —
    the features that actually reach the estimators."""
    produced = {normalize_name(name) for name in produced_columns}
    available = [
        name for name in selected_feature_names
        if normalize_name(name) in produced
    ]
    missing = [
        name for name in selected_feature_names
        if normalize_name(name) not in produced
    ]
    return {
        "n_selected": len(selected_feature_names),
        "n_available": len(available),
        "missing": missing,
        "coverage": len(available) / max(1, len(selected_feature_names)),
    }


# ---------------------------------------------------------------------------
# Chunk-local window features (step 3a path — only used when Src/Dst IP and
# Timestamp exist; the 2018 slice files mostly do not, so the frozen
# base-features-only variant is what gets scored).
# ---------------------------------------------------------------------------

def compute_chunk_window_features(
    metadata: pd.DataFrame,
    chunk_ids: np.ndarray,
) -> tuple[dict[str, np.ndarray], np.ndarray]:
    """Past-only window features computed *within each contiguous chunk only*.

    Uses the shared ``detector.features`` batch implementation (the same code
    path as training) — no copied logic. ``metadata`` must contain the
    canonical columns required by ``compute_past_*_window_features``;
    ``chunk_ids`` assigns each row to a contiguous byte-range chunk. Window
    state is reset at chunk boundaries because slices are non-contiguous.

    Returns ``(features_by_name, incomplete_history_mask)`` where the mask is
    True for rows whose timestamp is within ``WINDOW_HISTORY_SECONDS`` of
    their chunk's first timestamp (incomplete history; excluded from headline
    numbers).
    """
    n = len(metadata)
    out: dict[str, np.ndarray] = {}
    for prefix, names, compute in (
        ("window", ALL_WINDOW_FEATURE_NAMES, compute_past_source_window_features),
        ("dest_window", ALL_DEST_WINDOW_FEATURE_NAMES,
         compute_past_destination_window_features),
    ):
        values = np.zeros((n, len(names)), dtype=np.float32)
        for chunk in np.unique(chunk_ids):
            mask = chunk_ids == chunk
            sub = metadata.loc[mask]
            if len(sub) == 0:
                continue
            block = compute(sub.reset_index(drop=True))
            # block columns follow ALL_*_WINDOW_FEATURE_NAMES order
            values[np.flatnonzero(mask)] = block
        for index, name in enumerate(names):
            out[name] = values[:, index]

    # Ratio features (same definitions as detector.features.make_features).
    def _col(name: str) -> np.ndarray:
        return out[name]

    flow_count = _col("window_flow_count")
    port_count = _col("window_distinct_dst_ports")
    host_count = _col("window_distinct_dst_ips")
    out["window_ports_per_flow"] = np.divide(
        port_count, flow_count, out=np.zeros_like(port_count),
        where=flow_count > 0,
    )
    out["window_hosts_per_flow"] = np.divide(
        host_count, flow_count, out=np.zeros_like(host_count),
        where=flow_count > 0,
    )
    d_flow = _col("dest_window_flow_count")
    d_ports = _col("dest_window_distinct_dst_ports")
    d_sources = _col("dest_window_distinct_src_ips")
    out["dest_window_ports_per_flow"] = np.divide(
        d_ports, d_flow, out=np.zeros_like(d_ports), where=d_flow > 0
    )
    out["dest_window_sources_per_flow"] = np.divide(
        d_sources, d_flow, out=np.zeros_like(d_sources), where=d_flow > 0
    )

    # Incomplete-history mask: rows within the largest scale of chunk start.
    parsed = parse_flow_timestamps(metadata["timestamp"].astype("string"))
    valid_time = parsed.notna().to_numpy()
    ts_ns = np.full(n, np.iinfo(np.int64).min, dtype=np.int64)
    ts_ns[valid_time] = (
        parsed[valid_time].astype("int64").to_numpy(dtype=np.int64)
    )
    incomplete = np.zeros(n, dtype=bool)
    for chunk in np.unique(chunk_ids):
        mask = np.flatnonzero(chunk_ids == chunk)
        chunk_times = ts_ns[mask]
        chunk_valid = valid_time[mask]
        if not chunk_valid.any():
            incomplete[mask] = True
            continue
        first = chunk_times[chunk_valid].min()
        horizon = WINDOW_HISTORY_SECONDS * 1_000_000_000
        incomplete[mask] = (chunk_times - first) < horizon
        incomplete[mask] &= chunk_valid
        incomplete[mask] |= ~chunk_valid
    return out, incomplete
