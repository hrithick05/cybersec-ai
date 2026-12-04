from __future__ import annotations

import re
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

SHORTCUT_COLUMNS = {
    "flowid", "sourceip", "srcip", "destinationip", "dstip", "timestamp",
    "destinationport", "srcport", "sourceport", "label", "attackcat",
    "attack", "category", "class", "traffic",
}

FAMILY_LABELS = (
    "DoS/DDoS",
    "BruteForce",
    "WebAttack",
    "Recon",
    "Botnet",
    "Infiltration",
    "Heartbleed",
)

WINDOW_FEATURE_NAMES = (
    "window_flow_count",
    "window_distinct_dst_ports",
    "window_distinct_dst_ips",
    "window_short_flow_share",
    "window_rst_or_no_reply_share",
    "window_mean_packets",
    "window_mean_bytes",
    "window_syn_only_flow_count",
    "window_same_service_flow_count",
)
WINDOW_RATIO_FEATURE_NAMES = (
    "window_short_flow_share",
    "window_rst_or_no_reply_share",
    "window_ports_per_flow",
    "window_hosts_per_flow",
)

# Exploratory ablation ("log_capped"): heavy-tailed count/magnitude columns
# are compressed with log1p(min(x, cap)). Caps are fixed a priori, not tuned
# on any held-out day.
LOG_COUNT_CAP = 512.0
LOG_MAGNITUDE_CAP = 262144.0


def _is_log_count_column(name: str) -> bool:
    normalized = normalize_name(name)
    if "ratio" in normalized or "share" in normalized:
        return False
    return (
        "count" in normalized
        or "packets" in normalized
        or "bytes" in normalized
    )
def normalize_name(value: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).strip().lower().replace("\ufeff", ""))


SAFE_AGGREGATE_FEATURES = {
    normalize_name(name)
    for name in (*WINDOW_FEATURE_NAMES, *WINDOW_RATIO_FEATURE_NAMES)
}


@dataclass(frozen=True)
class _WindowFlow:
    timestamp_ns: int
    destination_port: int
    destination_ip: str | None
    short: bool
    reset_or_no_reply: bool
    syn_only: bool
    packets: float
    bytes: float


@dataclass
class _SourceWindowState:
    committed: deque[_WindowFlow] = field(default_factory=deque)
    pending: list[_WindowFlow] = field(default_factory=list)
    pending_timestamp_ns: int | None = None
    last_timestamp_ns: int | None = None
    ports: Counter[int] = field(default_factory=Counter)
    destinations: Counter[str] = field(default_factory=Counter)
    short_count: int = 0
    reset_or_no_reply_count: int = 0
    syn_only_count: int = 0
    packet_sum: float = 0.0
    byte_sum: float = 0.0


class StreamingSourceWindowFeatures:
    """Past-only per-source features for timestamp-ordered flow streams.

    Memory is bounded: at most ``max_sources`` source states are retained
    (least-recently-active evicted first) and states idle longer than
    ``source_ttl_seconds`` are evicted during periodic sweeps. Flows for a
    single source must arrive in nondecreasing timestamp order; an
    out-of-order flow raises ``ValueError`` so the caller can skip and log
    the event rather than silently corrupting the window.
    """

    def __init__(
        self,
        max_sources: int = 50_000,
        source_ttl_seconds: float = 600.0,
        sweep_interval: int = 1024,
    ) -> None:
        if max_sources < 1:
            raise ValueError("max_sources must be positive")
        if source_ttl_seconds <= 0:
            raise ValueError("source_ttl_seconds must be positive")
        self.max_sources = int(max_sources)
        self.source_ttl_ns = int(source_ttl_seconds * 1_000_000_000)
        self.sweep_interval = int(sweep_interval)
        self._states: dict[str, _SourceWindowState] = {}
        self._state_order: deque[str] = deque()
        self._missing_source_sequence = 0
        self._observations = 0
        self.evicted_states = 0

    def _touch(self, source: str, timestamp_ns: int) -> None:
        state = self._states[source]
        state.last_timestamp_ns = timestamp_ns

    def _evict_for_capacity(self) -> None:
        while len(self._states) > self.max_sources:
            oldest = self._state_order.popleft()
            if oldest in self._states:
                del self._states[oldest]
                self.evicted_states += 1

    def _sweep_idle(self, now_ns: int) -> None:
        stale = [
            source for source, state in self._states.items()
            if state.last_timestamp_ns is not None
            and now_ns - state.last_timestamp_ns > self.source_ttl_ns
        ]
        for source in stale:
            del self._states[source]
            self.evicted_states += 1
        # Rebuild the LRU order without stale entries.
        self._state_order = deque(
            source for source in self._state_order if source in self._states
        )

    def state_count(self) -> int:
        return len(self._states)

    @staticmethod
    def _number(value: Any, default: float) -> float:
        try:
            if pd.isna(value):
                return default
            return float(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _text(value: Any) -> str | None:
        if value is None or pd.isna(value):
            return None
        text = str(value).strip().lower()
        return text or None

    def _commit_pending(self, state: _SourceWindowState) -> None:
        for flow in state.pending:
            state.committed.append(flow)
            if flow.destination_port >= 0:
                state.ports[flow.destination_port] += 1
            if flow.destination_ip is not None:
                state.destinations[flow.destination_ip] += 1
            state.short_count += int(flow.short)
            state.reset_or_no_reply_count += int(flow.reset_or_no_reply)
            state.syn_only_count += int(flow.syn_only)
            state.packet_sum += flow.packets
            state.byte_sum += flow.bytes
        state.pending.clear()

    @staticmethod
    def _expire(state: _SourceWindowState, timestamp_ns: int) -> None:
        cutoff_ns = timestamp_ns - 60 * 1_000_000_000
        while state.committed and state.committed[0].timestamp_ns < cutoff_ns:
            expired = state.committed.popleft()
            if expired.destination_port >= 0:
                state.ports[expired.destination_port] -= 1
                if state.ports[expired.destination_port] == 0:
                    del state.ports[expired.destination_port]
            if expired.destination_ip is not None:
                state.destinations[expired.destination_ip] -= 1
                if state.destinations[expired.destination_ip] == 0:
                    del state.destinations[expired.destination_ip]
            state.short_count -= int(expired.short)
            state.reset_or_no_reply_count -= int(expired.reset_or_no_reply)
            state.syn_only_count -= int(expired.syn_only)
            state.packet_sum -= expired.packets
            state.byte_sum -= expired.bytes

    def observe(self, flow: dict[str, Any]) -> np.ndarray:
        required = {
            "source_ip", "destination_ip", "destination_port", "timestamp",
            "duration_us", "forward_packets", "backward_packets",
            "forward_bytes", "backward_bytes", "rst_flag_count",
            "syn_flag_count", "ack_flag_count",
        }
        missing = required - set(flow)
        if missing:
            raise ValueError(f"Flow-window metadata is missing fields: {sorted(missing)}")
        parsed = parse_flow_timestamps(pd.Series([flow["timestamp"]])).iloc[0]
        if pd.isna(parsed):
            raise ValueError("Flow-window timestamp is invalid")
        timestamp_ns = int(parsed.value)
        source = self._text(flow["source_ip"])
        if source is None:
            source = f"__missing_source_{self._missing_source_sequence}"
            self._missing_source_sequence += 1
        destination = self._text(flow["destination_ip"])
        destination_port = int(self._number(flow["destination_port"], -1))
        duration = self._number(flow["duration_us"], float("nan"))
        forward_packets = self._number(flow["forward_packets"], 0.0)
        backward_packets = self._number(flow["backward_packets"], 0.0)
        forward_bytes = self._number(flow["forward_bytes"], 0.0)
        backward_bytes = self._number(flow["backward_bytes"], 0.0)
        rst_flags = self._number(flow["rst_flag_count"], 0.0)
        syn_flags = self._number(flow["syn_flag_count"], 0.0)
        ack_flags = self._number(flow["ack_flag_count"], 0.0)
        state = self._states.get(source)
        if state is None:
            state = _SourceWindowState()
            self._states[source] = state
            self._state_order.append(source)
        self._touch(source, timestamp_ns)
        self._observations += 1
        if self._observations % self.sweep_interval == 0:
            self._sweep_idle(timestamp_ns)
        self._evict_for_capacity()

        if state.pending_timestamp_ns is not None:
            if timestamp_ns < state.pending_timestamp_ns:
                raise ValueError(
                    "Flows for a source must arrive in nondecreasing timestamp order"
                )
            if timestamp_ns > state.pending_timestamp_ns:
                self._commit_pending(state)
                state.pending_timestamp_ns = None
        self._expire(state, timestamp_ns)

        count = len(state.committed)
        values = np.asarray((
            count,
            len(state.ports),
            len(state.destinations),
            state.short_count / count if count else 0.0,
            state.reset_or_no_reply_count / count if count else 0.0,
            state.packet_sum / count if count else 0.0,
            state.byte_sum / count if count else 0.0,
            state.syn_only_count,
            state.ports.get(destination_port, 0) if destination_port >= 0 else 0,
        ), dtype=np.float32)
        current = _WindowFlow(
            timestamp_ns=timestamp_ns,
            destination_port=destination_port,
            destination_ip=destination,
            short=duration < 1_000_000,
            reset_or_no_reply=rst_flags > 0 or backward_packets <= 0,
            syn_only=syn_flags > 0 and ack_flags <= 0,
            packets=forward_packets + backward_packets,
            bytes=forward_bytes + backward_bytes,
        )
        if state.pending_timestamp_ns is None:
            state.pending_timestamp_ns = timestamp_ns
        state.pending.append(current)
        return values


def normalize_raw_label(value: object) -> str:
    return re.sub(r"\s+", " ", str(value).replace("\u2013", "-").replace("\u2014", "-").strip())


def is_shortcut(name: object) -> bool:
    normalized = normalize_name(name)
    if normalized in SAFE_AGGREGATE_FEATURES:
        return False
    return (
        normalized in SHORTCUT_COLUMNS
        or "timestamp" in normalized
        or "flowid" in normalized
        or "ip" in normalized
        or normalized.endswith("port")
    )


def map_family(value: object, rare_labels: set[str] | None = None) -> str:
    raw = normalize_raw_label(value)
    compact = normalize_name(raw)
    if compact in {"benign", "normal", "background", "0"}:
        return "Benign"
    if rare_labels and raw in rare_labels:
        return "Other attack"
    if "webattack" in compact or any(token in compact for token in ("sqli", "sqlinjection", "xss")):
        return "WebAttack"
    if "patator" in compact or "bruteforce" in compact:
        return "BruteForce"
    if "heartbleed" in compact:
        return "Heartbleed"
    if "infiltration" in compact or "infilteration" in compact:
        return "Infiltration"
    if "portscan" in compact or compact == "scan":
        return "Recon"
    if "bot" in compact:
        return "Botnet"
    if any(token in compact for token in ("ddos", "dos", "goldeneye", "hulk", "slowloris", "slowhttptest")):
        return "DoS/DDoS"
    return "OtherAttack"


def parse_flow_timestamps(values: pd.Series) -> pd.Series:
    return pd.to_datetime(
        values.astype("string").str.strip(),
        errors="coerce",
        dayfirst=True,
        format="mixed",
        utc=True,
    )


def compute_past_source_window_features(metadata: pd.DataFrame) -> np.ndarray:
    required = {
        "source_ip", "destination_ip", "destination_port", "timestamp",
        "duration_us", "forward_packets", "backward_packets",
        "forward_bytes", "backward_bytes", "rst_flag_count",
        "syn_flag_count", "ack_flag_count",
    }
    missing = required - set(metadata.columns)
    if missing:
        raise ValueError(f"Flow-window metadata is missing fields: {sorted(missing)}")

    size = len(metadata)
    result = np.zeros((size, len(WINDOW_FEATURE_NAMES)), dtype=np.float32)
    if not size:
        return result

    parsed = parse_flow_timestamps(metadata["timestamp"])
    valid_time = parsed.notna().to_numpy()
    if not valid_time.any():
        return result
    timestamps = parsed.astype("int64").to_numpy(dtype=np.int64, copy=False)

    sources = metadata["source_ip"].astype("string").str.strip().str.lower()
    source_codes, _ = pd.factorize(sources, sort=False)
    missing_source = source_codes < 0
    source_codes = source_codes.astype(np.int64, copy=False)
    source_codes[missing_source] = (
        int(source_codes[~missing_source].max() + 1)
        if (~missing_source).any()
        else 0
    ) + np.flatnonzero(missing_source)

    def text_values(name: str) -> np.ndarray:
        values = metadata[name].astype("string").str.strip().to_numpy(dtype=object)
        return np.asarray(
            [None if pd.isna(value) or not str(value) else str(value) for value in values],
            dtype=object,
        )

    destination_ips = text_values("destination_ip")
    destination_ports = pd.to_numeric(
        metadata["destination_port"], errors="coerce"
    ).fillna(-1).to_numpy(dtype=np.int64)
    duration = pd.to_numeric(
        metadata["duration_us"], errors="coerce"
    ).to_numpy(dtype=np.float64)
    forward_packets = pd.to_numeric(
        metadata["forward_packets"], errors="coerce"
    ).fillna(0).to_numpy(dtype=np.float64)
    backward_packets = pd.to_numeric(
        metadata["backward_packets"], errors="coerce"
    ).fillna(0).to_numpy(dtype=np.float64)
    forward_bytes = pd.to_numeric(
        metadata["forward_bytes"], errors="coerce"
    ).fillna(0).to_numpy(dtype=np.float64)
    backward_bytes = pd.to_numeric(
        metadata["backward_bytes"], errors="coerce"
    ).fillna(0).to_numpy(dtype=np.float64)
    rst_flags = pd.to_numeric(
        metadata["rst_flag_count"], errors="coerce"
    ).fillna(0).to_numpy(dtype=np.float64)
    syn_flags = pd.to_numeric(
        metadata["syn_flag_count"], errors="coerce"
    ).fillna(0).to_numpy(dtype=np.float64)
    ack_flags = pd.to_numeric(
        metadata["ack_flag_count"], errors="coerce"
    ).fillna(0).to_numpy(dtype=np.float64)

    positions = np.flatnonzero(valid_time)
    order = np.lexsort((
        positions,
        timestamps[positions],
        source_codes[positions],
    ))
    ordered = positions[order]
    ordered_sources = source_codes[ordered]
    cutoff_ns = 60 * 1_000_000_000
    source_start = 0
    while source_start < len(ordered):
        source_end = source_start + 1
        while (
            source_end < len(ordered)
            and ordered_sources[source_end] == ordered_sources[source_start]
        ):
            source_end += 1

        port_counts: Counter[int] = Counter()
        destination_counts: Counter[str] = Counter()
        short_count = 0
        reset_or_no_reply_count = 0
        syn_only_count = 0
        packet_sum = 0.0
        byte_sum = 0.0
        left = source_start
        cursor = source_start
        while cursor < source_end:
            current_time = timestamps[ordered[cursor]]
            while (
                left < cursor
                and timestamps[ordered[left]] < current_time - cutoff_ns
            ):
                expired = ordered[left]
                expired_port = int(destination_ports[expired])
                expired_ip = destination_ips[expired]
                if expired_port >= 0:
                    port_counts[expired_port] -= 1
                    if port_counts[expired_port] == 0:
                        del port_counts[expired_port]
                if expired_ip is not None:
                    destination_counts[expired_ip] -= 1
                    if destination_counts[expired_ip] == 0:
                        del destination_counts[expired_ip]
                if duration[expired] < 1_000_000:
                    short_count -= 1
                if rst_flags[expired] > 0 or backward_packets[expired] <= 0:
                    reset_or_no_reply_count -= 1
                if syn_flags[expired] > 0 and ack_flags[expired] <= 0:
                    syn_only_count -= 1
                packet_sum -= forward_packets[expired] + backward_packets[expired]
                byte_sum -= forward_bytes[expired] + backward_bytes[expired]
                left += 1

            end_same_time = cursor + 1
            while (
                end_same_time < source_end
                and timestamps[ordered[end_same_time]] == current_time
            ):
                end_same_time += 1

            count = cursor - left
            for position in range(cursor, end_same_time):
                row = ordered[position]
                same_service = int(destination_ports[row])
                result[row] = (
                    count,
                    len(port_counts),
                    len(destination_counts),
                    short_count / count if count else 0.0,
                    reset_or_no_reply_count / count if count else 0.0,
                    packet_sum / count if count else 0.0,
                    byte_sum / count if count else 0.0,
                    syn_only_count,
                    port_counts.get(same_service, 0) if same_service >= 0 else 0,
                )

            for position in range(cursor, end_same_time):
                row = ordered[position]
                port = int(destination_ports[row])
                destination = destination_ips[row]
                if port >= 0:
                    port_counts[port] += 1
                if destination is not None:
                    destination_counts[destination] += 1
                if duration[row] < 1_000_000:
                    short_count += 1
                if rst_flags[row] > 0 or backward_packets[row] <= 0:
                    reset_or_no_reply_count += 1
                if syn_flags[row] > 0 and ack_flags[row] <= 0:
                    syn_only_count += 1
                packet_sum += forward_packets[row] + backward_packets[row]
                byte_sum += forward_bytes[row] + backward_bytes[row]
            cursor = end_same_time
        source_start = source_end

    return result


def raw_attack_label(value: object) -> str:
    return normalize_raw_label(value) or "UNKNOWN_LABEL"


def feature_columns(columns: list[object]) -> tuple[list[str], list[str]]:
    source_columns: list[str] = []
    feature_names: list[str] = []
    seen: set[str] = set()
    for column in columns:
        original = str(column).strip()
        normalized = normalize_name(original)
        if is_shortcut(normalized):
            continue
        canonical = re.sub(r"[^a-z0-9]+", "_", original.lower()).strip("_")
        if canonical and canonical not in seen:
            source_columns.append(original)
            feature_names.append(canonical)
            seen.add(canonical)
    return source_columns, feature_names


def make_features(
    frame: pd.DataFrame,
    source_columns: list[str],
    window_features: np.ndarray | None = None,
    window_feature_mode: str = "full",
) -> pd.DataFrame:
    if window_feature_mode not in {"full", "none", "ratios_only", "log_capped"}:
        raise ValueError(f"Unknown window feature mode: {window_feature_mode}")
    columns = {str(column).strip(): column for column in frame.columns}
    out: dict[str, pd.Series] = {}
    for source in source_columns:
        key = re.sub(r"[^a-z0-9]+", "_", source.lower()).strip("_")
        actual = columns.get(source)
        if actual is not None:
            out[key] = pd.to_numeric(frame[actual], errors="coerce")
    features = pd.DataFrame(out, index=frame.index)
    by_name = {normalize_name(name): name for name in features.columns}

    def pick(*names: str) -> pd.Series | None:
        for name in names:
            actual = by_name.get(normalize_name(name))
            if actual:
                return features[actual]
        return None

    fwd_packets = pick("Total Fwd Packets", "Total Fwd Packets")
    bwd_packets = pick("Total Backward Packets")
    fwd_bytes = pick("Total Length of Fwd Packets")
    bwd_bytes = pick("Total Length of Bwd Packets")
    if fwd_packets is not None and bwd_packets is not None:
        features["ratio_fwd_bwd_packets"] = fwd_packets / (bwd_packets.abs() + 1.0)
    if fwd_bytes is not None and bwd_bytes is not None:
        features["ratio_fwd_bwd_bytes"] = fwd_bytes / (bwd_bytes.abs() + 1.0)
    if fwd_bytes is not None and fwd_packets is not None:
        features["ratio_fwd_bytes_per_packet"] = fwd_bytes / (fwd_packets.abs() + 1.0)
    if bwd_bytes is not None and bwd_packets is not None:
        features["ratio_bwd_bytes_per_packet"] = bwd_bytes / (bwd_packets.abs() + 1.0)

    syn = pick("SYN Flag Count")
    ack = pick("ACK Flag Count")
    fin = pick("FIN Flag Count")
    rst = pick("RST Flag Count")
    if syn is not None and ack is not None:
        features["ratio_syn_ack"] = syn / (ack.abs() + 1.0)
    if fin is not None and syn is not None and ack is not None and rst is not None:
        flag_total = fin.abs() + syn.abs() + ack.abs() + rst.abs()
        features["ratio_flag_activity"] = (
            flag_total / (flag_total + 1.0)
        )
    if window_features is not None and window_feature_mode in {"full", "log_capped"}:
        window_values = np.asarray(window_features, dtype=np.float32)
        if window_values.shape != (len(frame), len(WINDOW_FEATURE_NAMES)):
            raise ValueError("Past-window features must align with input rows")
        for index, name in enumerate(WINDOW_FEATURE_NAMES):
            features[name] = pd.Series(window_values[:, index], index=frame.index)
    elif window_features is not None and window_feature_mode == "ratios_only":
        window_values = np.asarray(window_features, dtype=np.float32)
        if window_values.shape != (len(frame), len(WINDOW_FEATURE_NAMES)):
            raise ValueError("Past-window features must align with input rows")
        indices = {name: index for index, name in enumerate(WINDOW_FEATURE_NAMES)}
        flow_count = window_values[:, indices["window_flow_count"]]
        port_count = window_values[:, indices["window_distinct_dst_ports"]]
        host_count = window_values[:, indices["window_distinct_dst_ips"]]
        features["window_short_flow_share"] = pd.Series(
            window_values[:, indices["window_short_flow_share"]], index=frame.index
        )
        features["window_rst_or_no_reply_share"] = pd.Series(
            window_values[:, indices["window_rst_or_no_reply_share"]],
            index=frame.index,
        )
        features["window_ports_per_flow"] = pd.Series(
            np.divide(port_count, flow_count, out=np.zeros_like(port_count),
                      where=flow_count > 0),
            index=frame.index,
        )
        features["window_hosts_per_flow"] = pd.Series(
            np.divide(host_count, flow_count, out=np.zeros_like(host_count),
                      where=flow_count > 0),
            index=frame.index,
        )
    if window_feature_mode == "log_capped":
        for column in features.columns:
            if not _is_log_count_column(str(column)):
                continue
            values = pd.to_numeric(features[column], errors="coerce")
            cap = (
                LOG_COUNT_CAP
                if "count" in normalize_name(column)
                else LOG_MAGNITUDE_CAP
            )
            features[column] = np.log1p(values.clip(lower=0, upper=cap))
    return features.replace([np.inf, -np.inf], np.nan)


def flow_group_ids(
    frame: pd.DataFrame,
    capture_day: str,
) -> np.ndarray:
    source_column = next(
        (column for column in frame.columns if normalize_name(column) in {"sourceip", "srcip"}),
        None,
    )
    time_column = next(
        (column for column in frame.columns if normalize_name(column) == "timestamp"),
        None,
    )
    if source_column is None or time_column is None:
        return np.asarray([f"{capture_day}:unknown:{i}" for i in range(len(frame))], dtype=object)
    timestamps = parse_flow_timestamps(frame[time_column])
    windows = (timestamps.astype("int64") // (5 * 60 * 1_000_000_000)).astype(str)
    sources = frame[source_column].astype(str).str.strip().str.lower()
    return (capture_day + "|" + sources + "|" + windows).to_numpy(dtype=object)
