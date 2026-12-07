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

# Additional per-scale aggregates. Every entry is a normalized/bounded
# quantity (entropy in [0, 1], coefficient of variation, a rate, or a
# share) — no new raw absolute per-key counts are introduced.
WINDOW_EXTRA_BASE_NAMES = (
    "port_entropy",
    "peer_entropy",
    "iat_cv",
    "flows_per_second",
    "syn_only_share",
    "same_service_share",
    "flows_per_dst_port",
)
SCALE_FEATURE_COUNT = len(WINDOW_FEATURE_NAMES) + len(WINDOW_EXTRA_BASE_NAMES)

# Multi-scale past windows. The 60-second block keeps the legacy
# ``window_*`` names and leading column positions; 10s and 300s blocks are
# appended after it. ``WINDOW_SCALE_SECONDS`` is the shared output order for
# both the offline batch computation and the streaming store.
WINDOW_SCALE_SECONDS = (60, 10, 300)
_WINDOW_10S_BASE = tuple(name[7:] for name in WINDOW_FEATURE_NAMES)
_WINDOW_300S_BASE = tuple(name[7:] for name in WINDOW_FEATURE_NAMES)
WINDOW_10S_FEATURE_NAMES = tuple(f"window10s_{name}" for name in _WINDOW_10S_BASE)
WINDOW_300S_FEATURE_NAMES = tuple(
    f"window300s_{name}" for name in _WINDOW_300S_BASE
)
# Extra (normalized) columns per scale. The 60s block uses ``window_``
# names; other scales reuse the ``window<scale>s_`` prefix convention.
WINDOW_EXTRA_60S_NAMES = tuple(f"window_{name}" for name in WINDOW_EXTRA_BASE_NAMES)
WINDOW_EXTRA_10S_NAMES = tuple(
    f"window10s_{name}" for name in WINDOW_EXTRA_BASE_NAMES
)
WINDOW_EXTRA_300S_NAMES = tuple(
    f"window300s_{name}" for name in WINDOW_EXTRA_BASE_NAMES
)
ALL_WINDOW_FEATURE_NAMES = (
    *WINDOW_FEATURE_NAMES,
    *WINDOW_EXTRA_60S_NAMES,
    *WINDOW_10S_FEATURE_NAMES,
    *WINDOW_EXTRA_10S_NAMES,
    *WINDOW_300S_FEATURE_NAMES,
    *WINDOW_EXTRA_300S_NAMES,
)

# Destination-side past-window aggregates: the same 60-second statistics as
# the source windows, keyed by destination IP with source IPs as peers. These
# capture inbound scan/flood breadth that per-source windows cannot see.
DEST_WINDOW_FEATURE_NAMES = (
    "dest_window_flow_count",
    "dest_window_distinct_dst_ports",
    "dest_window_distinct_src_ips",
    "dest_window_short_flow_share",
    "dest_window_rst_or_no_reply_share",
    "dest_window_mean_packets",
    "dest_window_mean_bytes",
    "dest_window_syn_only_flow_count",
    "dest_window_same_service_flow_count",
)
DEST_WINDOW_RATIO_FEATURE_NAMES = (
    "dest_window_ports_per_flow",
    "dest_window_sources_per_flow",
)
_DEST_10S_BASE = tuple(name[12:] for name in DEST_WINDOW_FEATURE_NAMES)
_DEST_300S_BASE = tuple(name[12:] for name in DEST_WINDOW_FEATURE_NAMES)
DEST_WINDOW_10S_FEATURE_NAMES = tuple(
    f"dest_window10s_{name}" for name in _DEST_10S_BASE
)
DEST_WINDOW_300S_FEATURE_NAMES = tuple(
    f"dest_window300s_{name}" for name in _DEST_300S_BASE
)
DEST_WINDOW_EXTRA_60S_NAMES = tuple(
    f"dest_window_{name}" for name in WINDOW_EXTRA_BASE_NAMES
)
DEST_WINDOW_EXTRA_10S_NAMES = tuple(
    f"dest_window10s_{name}" for name in WINDOW_EXTRA_BASE_NAMES
)
DEST_WINDOW_EXTRA_300S_NAMES = tuple(
    f"dest_window300s_{name}" for name in WINDOW_EXTRA_BASE_NAMES
)
ALL_DEST_WINDOW_FEATURE_NAMES = (
    *DEST_WINDOW_FEATURE_NAMES,
    *DEST_WINDOW_EXTRA_60S_NAMES,
    *DEST_WINDOW_10S_FEATURE_NAMES,
    *DEST_WINDOW_EXTRA_10S_NAMES,
    *DEST_WINDOW_300S_FEATURE_NAMES,
    *DEST_WINDOW_EXTRA_300S_NAMES,
)
SERVING_WINDOW_FEATURE_NAMES = (
    *ALL_WINDOW_FEATURE_NAMES,
    *WINDOW_RATIO_FEATURE_NAMES,
    *ALL_DEST_WINDOW_FEATURE_NAMES,
    *DEST_WINDOW_RATIO_FEATURE_NAMES,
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
    normalize_name(name) for name in SERVING_WINDOW_FEATURE_NAMES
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
    iat_ns: float = float("nan")


@dataclass
class _WindowScaleState:
    committed: deque[_WindowFlow] = field(default_factory=deque)
    ports: Counter[int] = field(default_factory=Counter)
    peers: Counter[str] = field(default_factory=Counter)
    short_count: int = 0
    reset_or_no_reply_count: int = 0
    syn_only_count: int = 0
    packet_sum: float = 0.0
    byte_sum: float = 0.0
    iat_sum: float = 0.0
    iat_sumsq: float = 0.0
    iat_count: int = 0


@dataclass
class _SourceWindowState:
    scales: dict[int, _WindowScaleState] = field(default_factory=dict)
    pending: list[_WindowFlow] = field(default_factory=list)
    pending_timestamp_ns: int | None = None
    last_timestamp_ns: int | None = None
    previous_timestamp_ns: int | None = None


class _KeyedWindowFeatures:
    """Past-only per-key features for timestamp-ordered flow streams.

    ``key_field`` selects the aggregation key (``source_ip`` or
    ``destination_ip``) and ``peer_field`` the IP counted for distinct-peer
    diversity. Memory is bounded: at most ``max_keys`` states are retained
    (least-recently-active evicted first) and states idle longer than
    ``key_ttl_seconds`` are evicted during periodic sweeps. Flows for a
    single key must arrive in nondecreasing timestamp order; an
    out-of-order flow raises ``ValueError`` so the caller can skip and log
    the event rather than silently corrupting the window.
    """

    def __init__(
        self,
        key_field: str,
        peer_field: str,
        max_keys: int = 50_000,
        key_ttl_seconds: float = 600.0,
        sweep_interval: int = 1024,
        window_seconds: tuple[int, ...] = WINDOW_SCALE_SECONDS,
    ) -> None:
        if max_keys < 1:
            raise ValueError("max_keys must be positive")
        if key_ttl_seconds <= 0:
            raise ValueError("key_ttl_seconds must be positive")
        if not window_seconds or any(int(v) <= 0 for v in window_seconds):
            raise ValueError("window_seconds must contain positive values")
        self.key_field = key_field
        self.peer_field = peer_field
        self.max_keys = int(max_keys)
        self.key_ttl_ns = int(key_ttl_seconds * 1_000_000_000)
        self.sweep_interval = int(sweep_interval)
        self.window_seconds = tuple(int(v) for v in window_seconds)
        self._states: dict[str, _SourceWindowState] = {}
        self._state_order: deque[str] = deque()
        self._missing_key_sequence = 0
        self._observations = 0
        self.evicted_states = 0

    def _touch(self, source: str, timestamp_ns: int) -> None:
        state = self._states[source]
        state.last_timestamp_ns = timestamp_ns

    def _evict_for_capacity(self) -> None:
        while len(self._states) > self.max_keys:
            oldest = self._state_order.popleft()
            if oldest in self._states:
                del self._states[oldest]
                self.evicted_states += 1

    def _sweep_idle(self, now_ns: int) -> None:
        stale = [
            source for source, state in self._states.items()
            if state.last_timestamp_ns is not None
            and now_ns - state.last_timestamp_ns > self.key_ttl_ns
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
            for scale in state.scales.values():
                scale.committed.append(flow)
                if flow.destination_port >= 0:
                    scale.ports[flow.destination_port] += 1
                if flow.destination_ip is not None:
                    scale.peers[flow.destination_ip] += 1
                scale.short_count += int(flow.short)
                scale.reset_or_no_reply_count += int(flow.reset_or_no_reply)
                scale.syn_only_count += int(flow.syn_only)
                scale.packet_sum += flow.packets
                scale.byte_sum += flow.bytes
                if not np.isnan(flow.iat_ns):
                    scale.iat_sum += flow.iat_ns
                    scale.iat_sumsq += flow.iat_ns * flow.iat_ns
                    scale.iat_count += 1
        state.pending.clear()

    @staticmethod
    def _expire_scale(scale: _WindowScaleState, cutoff_ns: int) -> None:
        while scale.committed and scale.committed[0].timestamp_ns < cutoff_ns:
            expired = scale.committed.popleft()
            if expired.destination_port >= 0:
                scale.ports[expired.destination_port] -= 1
                if scale.ports[expired.destination_port] == 0:
                    del scale.ports[expired.destination_port]
            if expired.destination_ip is not None:
                scale.peers[expired.destination_ip] -= 1
                if scale.peers[expired.destination_ip] == 0:
                    del scale.peers[expired.destination_ip]
            scale.short_count -= int(expired.short)
            scale.reset_or_no_reply_count -= int(expired.reset_or_no_reply)
            scale.syn_only_count -= int(expired.syn_only)
            scale.packet_sum -= expired.packets
            scale.byte_sum -= expired.bytes
            if not np.isnan(expired.iat_ns):
                scale.iat_sum -= expired.iat_ns
                scale.iat_sumsq -= expired.iat_ns * expired.iat_ns
                scale.iat_count -= 1

    def _expire(self, state: _SourceWindowState, timestamp_ns: int) -> None:
        for seconds, scale in state.scales.items():
            self._expire_scale(
                scale, timestamp_ns - seconds * 1_000_000_000
            )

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
        key = self._text(flow[self.key_field])
        if key is None:
            key = f"__missing_key_{self._missing_key_sequence}"
            self._missing_key_sequence += 1
        peer = self._text(flow[self.peer_field])
        destination_port = int(self._number(flow["destination_port"], -1))
        duration = self._number(flow["duration_us"], float("nan"))
        forward_packets = self._number(flow["forward_packets"], 0.0)
        backward_packets = self._number(flow["backward_packets"], 0.0)
        forward_bytes = self._number(flow["forward_bytes"], 0.0)
        backward_bytes = self._number(flow["backward_bytes"], 0.0)
        rst_flags = self._number(flow["rst_flag_count"], 0.0)
        syn_flags = self._number(flow["syn_flag_count"], 0.0)
        ack_flags = self._number(flow["ack_flag_count"], 0.0)
        state = self._states.get(key)
        if state is None:
            state = _SourceWindowState(
                scales={
                    seconds: _WindowScaleState()
                    for seconds in self.window_seconds
                }
            )
            self._states[key] = state
            self._state_order.append(key)
        self._touch(key, timestamp_ns)
        iat_ns = (
            float(timestamp_ns - state.previous_timestamp_ns)
            if state.previous_timestamp_ns is not None
            else float("nan")
        )
        state.previous_timestamp_ns = timestamp_ns
        self._observations += 1
        if self._observations % self.sweep_interval == 0:
            self._sweep_idle(timestamp_ns)
        self._evict_for_capacity()

        if state.pending_timestamp_ns is not None:
            if timestamp_ns < state.pending_timestamp_ns:
                raise ValueError(
                    f"Flows for a {self.key_field} must arrive in nondecreasing timestamp order"
                )
            if timestamp_ns > state.pending_timestamp_ns:
                self._commit_pending(state)
                state.pending_timestamp_ns = None
        self._expire(state, timestamp_ns)

        scale_values: list[float] = []
        for seconds in self.window_seconds:
            scale = state.scales[seconds]
            count = len(scale.committed)
            scale_values.extend((
                count,
                len(scale.ports),
                len(scale.peers),
                scale.short_count / count if count else 0.0,
                scale.reset_or_no_reply_count / count if count else 0.0,
                scale.packet_sum / count if count else 0.0,
                scale.byte_sum / count if count else 0.0,
                scale.syn_only_count,
                scale.ports.get(destination_port, 0) if destination_port >= 0 else 0,
                _normalized_entropy(scale.ports),
                _normalized_entropy(scale.peers),
                _iat_cv(scale.iat_sum, scale.iat_sumsq, scale.iat_count),
                count / seconds,
                scale.syn_only_count / count if count else 0.0,
                (
                    scale.ports.get(destination_port, 0) / count
                    if count and destination_port >= 0 else 0.0
                ),
                count / len(scale.ports) if scale.ports else 0.0,
            ))
        values = np.asarray(scale_values, dtype=np.float32)
        current = _WindowFlow(
            timestamp_ns=timestamp_ns,
            destination_port=destination_port,
            destination_ip=peer,
            short=duration < 1_000_000,
            reset_or_no_reply=rst_flags > 0 or backward_packets <= 0,
            syn_only=syn_flags > 0 and ack_flags <= 0,
            packets=forward_packets + backward_packets,
            bytes=forward_bytes + backward_bytes,
            iat_ns=iat_ns,
        )
        if state.pending_timestamp_ns is None:
            state.pending_timestamp_ns = timestamp_ns
        state.pending.append(current)
        return values


class StreamingSourceWindowFeatures(_KeyedWindowFeatures):
    """Past-only per-source features for timestamp-ordered flow streams."""

    def __init__(
        self,
        max_sources: int = 50_000,
        source_ttl_seconds: float = 600.0,
        sweep_interval: int = 1024,
    ) -> None:
        super().__init__(
            "source_ip",
            "destination_ip",
            max_keys=max_sources,
            key_ttl_seconds=source_ttl_seconds,
            sweep_interval=sweep_interval,
        )


class StreamingDestinationWindowFeatures(_KeyedWindowFeatures):
    """Past-only per-destination features for timestamp-ordered flow streams.

    Keyed by ``destination_ip`` with ``source_ip`` as the distinct-peer
    dimension, mirroring ``compute_past_destination_window_features``.
    """

    def __init__(
        self,
        max_destinations: int = 50_000,
        destination_ttl_seconds: float = 600.0,
        sweep_interval: int = 1024,
    ) -> None:
        super().__init__(
            "destination_ip",
            "source_ip",
            max_keys=max_destinations,
            key_ttl_seconds=destination_ttl_seconds,
            sweep_interval=sweep_interval,
        )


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


def _normalized_entropy(counts: Counter) -> float:
    """Shannon entropy of a count distribution normalized to [0, 1]."""
    total = sum(counts.values())
    distinct = len(counts)
    if total <= 0 or distinct <= 1:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        if count > 0:
            probability = count / total
            entropy -= probability * np.log2(probability)
    return float(entropy / np.log2(distinct))


def _iat_cv(iat_sum: float, iat_sumsq: float, iat_count: int) -> float:
    """Coefficient of variation of inter-arrival times; 0 when undefined."""
    if iat_count < 2:
        return 0.0
    mean = iat_sum / iat_count
    if mean <= 0:
        return 0.0
    variance = max(0.0, iat_sumsq / iat_count - mean * mean)
    return float(np.sqrt(variance) / mean)


def parse_flow_timestamps(values: pd.Series) -> pd.Series:
    return pd.to_datetime(
        values.astype("string").str.strip(),
        errors="coerce",
        dayfirst=True,
        format="mixed",
        utc=True,
    )


def _compute_past_window_features(
    metadata: pd.DataFrame,
    key_column: str,
    peer_column: str,
) -> np.ndarray:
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
    result = np.zeros(
        (size, SCALE_FEATURE_COUNT * len(WINDOW_SCALE_SECONDS)),
        dtype=np.float32,
    )
    if not size:
        return result

    parsed = parse_flow_timestamps(metadata["timestamp"])
    valid_time = parsed.notna().to_numpy()
    if not valid_time.any():
        return result
    timestamps = parsed.astype("int64").to_numpy(dtype=np.int64, copy=False)

    keys = metadata[key_column].astype("string").str.strip().str.lower()
    key_codes, _ = pd.factorize(keys, sort=False)
    missing_key = key_codes < 0
    key_codes = key_codes.astype(np.int64, copy=False)
    key_codes[missing_key] = (
        int(key_codes[~missing_key].max() + 1)
        if (~missing_key).any()
        else 0
    ) + np.flatnonzero(missing_key)

    def text_values(name: str) -> np.ndarray:
        values = metadata[name].astype("string").str.strip().to_numpy(dtype=object)
        return np.asarray(
            [None if pd.isna(value) or not str(value) else str(value) for value in values],
            dtype=object,
        )

    peer_ips = text_values(peer_column)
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
        key_codes[positions],
    ))
    ordered = positions[order]
    ordered_keys = key_codes[ordered]
    # Inter-arrival time (ns) between consecutive flows of the same key in
    # timestamp order; the first flow of each key has no defined IAT.
    iat_values = np.full(size, np.nan, dtype=np.float64)
    for index in range(1, len(ordered)):
        if ordered_keys[index] == ordered_keys[index - 1]:
            iat_values[ordered[index]] = float(
                timestamps[ordered[index]] - timestamps[ordered[index - 1]]
            )
    feature_width = SCALE_FEATURE_COUNT
    key_start = 0
    while key_start < len(ordered):
        key_end = key_start + 1
        while (
            key_end < len(ordered)
            and ordered_keys[key_end] == ordered_keys[key_start]
        ):
            key_end += 1

        for block, seconds in enumerate(WINDOW_SCALE_SECONDS):
            cutoff_ns = seconds * 1_000_000_000
            column = block * feature_width
            port_counts: Counter[int] = Counter()
            peer_counts: Counter[str] = Counter()
            short_count = 0
            reset_or_no_reply_count = 0
            syn_only_count = 0
            packet_sum = 0.0
            byte_sum = 0.0
            iat_sum = 0.0
            iat_sumsq = 0.0
            iat_count = 0
            left = key_start
            cursor = key_start
            while cursor < key_end:
                current_time = timestamps[ordered[cursor]]
                while (
                    left < cursor
                    and timestamps[ordered[left]] < current_time - cutoff_ns
                ):
                    expired = ordered[left]
                    expired_port = int(destination_ports[expired])
                    expired_ip = peer_ips[expired]
                    if expired_port >= 0:
                        port_counts[expired_port] -= 1
                        if port_counts[expired_port] == 0:
                            del port_counts[expired_port]
                    if expired_ip is not None:
                        peer_counts[expired_ip] -= 1
                        if peer_counts[expired_ip] == 0:
                            del peer_counts[expired_ip]
                    if duration[expired] < 1_000_000:
                        short_count -= 1
                    if rst_flags[expired] > 0 or backward_packets[expired] <= 0:
                        reset_or_no_reply_count -= 1
                    if syn_flags[expired] > 0 and ack_flags[expired] <= 0:
                        syn_only_count -= 1
                    packet_sum -= forward_packets[expired] + backward_packets[expired]
                    byte_sum -= forward_bytes[expired] + backward_bytes[expired]
                    expired_iat = iat_values[expired]
                    if not np.isnan(expired_iat):
                        iat_sum -= expired_iat
                        iat_sumsq -= expired_iat * expired_iat
                        iat_count -= 1
                    left += 1

                end_same_time = cursor + 1
                while (
                    end_same_time < key_end
                    and timestamps[ordered[end_same_time]] == current_time
                ):
                    end_same_time += 1

                count = cursor - left
                port_entropy = _normalized_entropy(port_counts)
                peer_entropy = _normalized_entropy(peer_counts)
                iat_cv = _iat_cv(iat_sum, iat_sumsq, iat_count)
                for position in range(cursor, end_same_time):
                    row = ordered[position]
                    same_service = int(destination_ports[row])
                    same_service_share = (
                        port_counts.get(same_service, 0) / count
                        if count and same_service >= 0 else 0.0
                    )
                    result[row, column:column + feature_width] = (
                        count,
                        len(port_counts),
                        len(peer_counts),
                        short_count / count if count else 0.0,
                        reset_or_no_reply_count / count if count else 0.0,
                        packet_sum / count if count else 0.0,
                        byte_sum / count if count else 0.0,
                        syn_only_count,
                        port_counts.get(same_service, 0) if same_service >= 0 else 0,
                        port_entropy,
                        peer_entropy,
                        iat_cv,
                        count / seconds,
                        syn_only_count / count if count else 0.0,
                        same_service_share,
                        count / len(port_counts) if port_counts else 0.0,
                    )

                for position in range(cursor, end_same_time):
                    row = ordered[position]
                    port = int(destination_ports[row])
                    peer = peer_ips[row]
                    if port >= 0:
                        port_counts[port] += 1
                    if peer is not None:
                        peer_counts[peer] += 1
                    if duration[row] < 1_000_000:
                        short_count += 1
                    if rst_flags[row] > 0 or backward_packets[row] <= 0:
                        reset_or_no_reply_count += 1
                    if syn_flags[row] > 0 and ack_flags[row] <= 0:
                        syn_only_count += 1
                    packet_sum += forward_packets[row] + backward_packets[row]
                    byte_sum += forward_bytes[row] + backward_bytes[row]
                    row_iat = iat_values[row]
                    if not np.isnan(row_iat):
                        iat_sum += row_iat
                        iat_sumsq += row_iat * row_iat
                        iat_count += 1
                cursor = end_same_time
        key_start = key_end

    return result


def compute_past_source_window_features(metadata: pd.DataFrame) -> np.ndarray:
    return _compute_past_window_features(
        metadata, key_column="source_ip", peer_column="destination_ip"
    )


def compute_past_destination_window_features(metadata: pd.DataFrame) -> np.ndarray:
    return _compute_past_window_features(
        metadata, key_column="destination_ip", peer_column="source_ip"
    )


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
    dest_window_features: np.ndarray | None = None,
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
        if window_values.shape != (len(frame), len(ALL_WINDOW_FEATURE_NAMES)):
            raise ValueError("Past-window features must align with input rows")
        for index, name in enumerate(ALL_WINDOW_FEATURE_NAMES):
            features[name] = pd.Series(window_values[:, index], index=frame.index)
    elif window_features is not None and window_feature_mode == "ratios_only":
        window_values = np.asarray(window_features, dtype=np.float32)
        if window_values.shape != (len(frame), len(ALL_WINDOW_FEATURE_NAMES)):
            raise ValueError("Past-window features must align with input rows")
        indices = {
            name: index for index, name in enumerate(ALL_WINDOW_FEATURE_NAMES)
        }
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
        # Normalized per-scale aggregates (entropy, IAT CV, rates, shares)
        # carry no absolute counts, so they belong in the ratios-only view.
        for block in range(len(WINDOW_SCALE_SECONDS)):
            for offset in range(len(WINDOW_EXTRA_BASE_NAMES)):
                index = block * SCALE_FEATURE_COUNT + len(WINDOW_FEATURE_NAMES) + offset
                name = ALL_WINDOW_FEATURE_NAMES[index]
                features[name] = pd.Series(window_values[:, index], index=frame.index)
    if dest_window_features is not None and window_feature_mode == "ratios_only":
        dest_values = np.asarray(dest_window_features, dtype=np.float32)
        if dest_values.shape != (len(frame), len(ALL_DEST_WINDOW_FEATURE_NAMES)):
            raise ValueError("Destination-window features must align with input rows")
        indices = {
            name: index
            for index, name in enumerate(ALL_DEST_WINDOW_FEATURE_NAMES)
        }
        flow_count = dest_values[:, indices["dest_window_flow_count"]]
        port_count = dest_values[:, indices["dest_window_distinct_dst_ports"]]
        source_count = dest_values[:, indices["dest_window_distinct_src_ips"]]
        features["dest_window_ports_per_flow"] = pd.Series(
            np.divide(port_count, flow_count, out=np.zeros_like(port_count),
                      where=flow_count > 0),
            index=frame.index,
        )
        features["dest_window_sources_per_flow"] = pd.Series(
            np.divide(source_count, flow_count, out=np.zeros_like(source_count),
                      where=flow_count > 0),
            index=frame.index,
        )
        for block in range(len(WINDOW_SCALE_SECONDS)):
            for offset in range(len(WINDOW_EXTRA_BASE_NAMES)):
                index = (
                    block * SCALE_FEATURE_COUNT
                    + len(DEST_WINDOW_FEATURE_NAMES) + offset
                )
                name = ALL_DEST_WINDOW_FEATURE_NAMES[index]
                features[name] = pd.Series(dest_values[:, index], index=frame.index)
    if dest_window_features is not None and window_feature_mode in {"full", "log_capped"}:
        dest_values = np.asarray(dest_window_features, dtype=np.float32)
        if dest_values.shape != (len(frame), len(ALL_DEST_WINDOW_FEATURE_NAMES)):
            raise ValueError("Destination-window features must align with input rows")
        for index, name in enumerate(ALL_DEST_WINDOW_FEATURE_NAMES):
            features[name] = pd.Series(dest_values[:, index], index=frame.index)
        indices = {
            name: index
            for index, name in enumerate(ALL_DEST_WINDOW_FEATURE_NAMES)
        }
        flow_count = dest_values[:, indices["dest_window_flow_count"]]
        port_count = dest_values[:, indices["dest_window_distinct_dst_ports"]]
        source_count = dest_values[:, indices["dest_window_distinct_src_ips"]]
        features["dest_window_ports_per_flow"] = pd.Series(
            np.divide(port_count, flow_count, out=np.zeros_like(port_count),
                      where=flow_count > 0),
            index=frame.index,
        )
        features["dest_window_sources_per_flow"] = pd.Series(
            np.divide(source_count, flow_count, out=np.zeros_like(source_count),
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
