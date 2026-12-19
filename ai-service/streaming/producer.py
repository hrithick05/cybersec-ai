"""CICIDS2017 CSV -> Kafka ``network.events`` producer.

Reads the supplied CICIDS2017 captures chunk-by-chunk, converts each flow row
into a JSON :class:`~streaming.schemas.NetworkEvent`, and publishes it to the
configured topic keyed by source IP so per-source ordering (required by the
past-only window features in ``detector.predict``) is preserved within a
partition.

Ground-truth ``Label`` values are never published: the model must predict
attack status from flow features alone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import random
import signal
import sys
import threading
import time
import uuid
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import pandas as pd

from streaming.schemas import NetworkEvent

logger = logging.getLogger("streaming.producer")

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = ROOT / "data" / "TrafficLabelling"
DEFAULT_TOPIC = "network.events"
DEFAULT_BOOTSTRAP = "localhost:9092"

# Columns consumed as event metadata rather than model features. Comparison is
# done on a normalized (alnum-only, lowercase) form so spacing/case variants in
# different captures still match.
_META_COLUMNS = {
    "flowid",
    "sourceip",
    "sourceport",
    "destinationip",
    "destinationport",
    "protocol",
    "timestamp",
    "label",
}


def _normalize_name(value: object) -> str:
    return "".join(
        ch for ch in str(value).strip().lower() if ch.isalnum()
    )


def _is_meta_column(name: object) -> bool:
    return _normalize_name(name) in _META_COLUMNS


def _synthetic_ip(seed: str) -> str:
    """Deterministic RFC1918 address used only when a row lacks an IP."""
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return f"10.{digest[0]}.{digest[1]}.{digest[2]}"


def _to_int(value: Any) -> int | None:
    try:
        if value is None or pd.isna(value):
            return None
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return int(number)


def _to_float(value: Any) -> float | None:
    try:
        if value is None or pd.isna(value):
            return None
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _parse_timestamp(value: Any) -> str | None:
    """Parse a CICIDS timestamp (dd/mm/yyyy HH:MM:SS) to ISO-8601 UTC."""
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return None
    try:
        parsed = pd.to_datetime(
            str(value).strip(), dayfirst=True, utc=True, errors="raise"
        )
    except (ValueError, TypeError):
        return None
    if pd.isna(parsed):
        return None
    return parsed.isoformat()


def row_to_event(
    row: dict[str, Any],
    *,
    capture_file: str = "",
    row_index: int = 0,
    demo_label: str | None = None,
    event_id: str | None = None,
) -> NetworkEvent | None:
    """Convert one CSV row dict into a validated NetworkEvent.

    Returns ``None`` when the row has no usable features at all.
    """
    features: dict[str, float] = {}
    for column, value in row.items():
        if _is_meta_column(column):
            continue
        number = _to_float(value)
        if number is not None:
            features[str(column).strip()] = number
    if not features:
        return None

    flow_id = row.get("Flow ID")
    seed = f"{capture_file}:{row_index}:{flow_id}"
    src_ip = str(row.get("Source IP") or "").strip()
    dst_ip = str(row.get("Destination IP") or "").strip()
    if not src_ip or src_ip.lower() == "nan":
        src_ip = _synthetic_ip(f"src:{seed}")
    if not dst_ip or dst_ip.lower() == "nan":
        dst_ip = _synthetic_ip(f"dst:{seed}")

    protocol = row.get("Protocol")
    protocol_value: int | str | None
    as_int = _to_int(protocol)
    if as_int is not None:
        protocol_value = as_int
    elif protocol is not None and not pd.isna(protocol):
        protocol_value = str(protocol).strip()
    else:
        protocol_value = None

    timestamp = _parse_timestamp(row.get("Timestamp")) or time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
    )

    return NetworkEvent(
        event_id=event_id or str(uuid.uuid4()),
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=_to_int(row.get("Source Port")),
        dst_port=_to_int(row.get("Destination Port")),
        protocol=protocol_value,
        features=features,
        capture_file=capture_file,
        demo_label=demo_label,
    )


_GROUND_TRUTH_FIELDS = {
    "label",
    "original_label",
    "raw_label",
    "family",
    "mapped_family",
    "label_quality_risk",
    "ground_truth",
    "is_attack",
    "attack",
    "target",
    "class",
    "class_label",
}


def iter_event_jsonl(
    events_path: Path,
    *,
    max_events: int | None = None,
    stop_event: threading.Event | None = None,
) -> Iterator[NetworkEvent]:
    """Read prepared events without allowing ground-truth labels into Kafka."""
    stop = stop_event or threading.Event()
    produced = 0
    with events_path.open(encoding="utf-8") as event_file:
        for line_number, line in enumerate(event_file, start=1):
            if stop.is_set():
                return
            if not line.strip():
                continue
            payload = json.loads(line)
            if not isinstance(payload, dict):
                raise TypeError(
                    f"Event JSONL line {line_number} must be an object"
                )
            keys = {_normalize_name(key) for key in payload}
            feature_keys = {
                _normalize_name(key)
                for key in (payload.get("features") or {})
            }
            forbidden = {
                _normalize_name(key) for key in _GROUND_TRUTH_FIELDS
            }
            if keys & forbidden or feature_keys & forbidden:
                raise ValueError(
                    f"Ground-truth fields are forbidden in event JSONL "
                    f"(line {line_number})"
                )
            yield NetworkEvent.model_validate(payload)
            produced += 1
            if max_events is not None and produced >= max_events:
                return


def iter_csv_events(
    csv_path: Path,
    *,
    chunk_size: int = 10_000,
    attack_ratio: float | None = None,
    demo_label: str | None = None,
) -> Iterator[NetworkEvent]:
    """Yield validated events from one CICIDS CSV, preserving row order.

    When ``attack_ratio`` is supplied, use the ground-truth label only to
    deterministically downsample the replay. Labels are never included in the
    emitted event.
    """
    if attack_ratio is not None and not 0.0 < attack_ratio <= 1.0:
        raise ValueError("attack_ratio must be greater than 0 and at most 1")

    attack_quotas: list[int] | None = None
    benign_quotas: list[int] | None = None
    label_name: str | None = None
    if attack_ratio is not None:
        header = pd.read_csv(
            csv_path, nrows=0, encoding="cp1252", low_memory=False
        )
        raw_label_name = next(
            (column for column in header.columns
             if _normalize_name(column) == "label"),
            None,
        )
        if raw_label_name is None:
            raise ValueError(
                f"Cannot apply attack_ratio: no Label column in {csv_path}"
            )
        label_name = str(raw_label_name).strip()

        chunk_counts: list[tuple[int, int]] = []
        for label_chunk in pd.read_csv(
            csv_path,
            usecols=[raw_label_name],
            chunksize=chunk_size,
            encoding="cp1252",
            low_memory=False,
            on_bad_lines="skip",
        ):
            label_chunk.columns = [
                str(column).strip() for column in label_chunk.columns
            ]
            labels = (
                label_chunk[label_name]
                .fillna("BENIGN")
                .astype(str)
                .str.strip()
                .str.upper()
            )
            benign_count = int(labels.eq("BENIGN").sum())
            chunk_counts.append((len(labels) - benign_count, benign_count))

        attack_total = sum(attacks for attacks, _ in chunk_counts)
        benign_total = sum(benign for _, benign in chunk_counts)
        if attack_total == 0:
            logger.warning(
                "Capture has no attack-labelled rows; skipping %s",
                csv_path.name,
            )
            return

        if benign_total == 0 or attack_ratio == 1.0:
            attack_to_keep, benign_to_keep = attack_total, 0
        elif attack_total / (attack_total + benign_total) >= attack_ratio:
            attack_to_keep = min(
                attack_total,
                int(math.floor(
                    benign_total * attack_ratio / (1.0 - attack_ratio) + 0.5
                )),
            )
            benign_to_keep = benign_total
        else:
            attack_to_keep = attack_total
            benign_to_keep = min(
                benign_total,
                int(math.floor(
                    attack_total * (1.0 - attack_ratio) / attack_ratio + 0.5
                )),
            )

        def allocate(keep: int, counts: list[int]) -> list[int]:
            total = sum(counts)
            if keep == 0 or total == 0:
                return [0] * len(counts)
            exact = [keep * count / total for count in counts]
            quotas = [int(value) for value in exact]
            remainder = keep - sum(quotas)
            order = sorted(
                range(len(counts)),
                key=lambda index: (exact[index] - quotas[index], -index),
                reverse=True,
            )
            for index in order[:remainder]:
                quotas[index] += 1
            return quotas

        attack_quotas = allocate(
            attack_to_keep, [attacks for attacks, _ in chunk_counts]
        )
        benign_quotas = allocate(
            benign_to_keep, [benign for _, benign in chunk_counts]
        )
        selected_total = attack_to_keep + benign_to_keep
        actual_ratio = attack_to_keep / selected_total if selected_total else 0
        logger.info(
            "Attack-ratio replay for %s: selected=%s/%s target=%.3f actual=%.3f",
            csv_path.name,
            selected_total,
            attack_total + benign_total,
            attack_ratio,
            actual_ratio,
        )

    reader = pd.read_csv(
        csv_path,
        chunksize=chunk_size,
        encoding="cp1252",
        low_memory=False,
        on_bad_lines="skip",
    )
    absolute_index = 0
    for chunk_index, chunk in enumerate(reader):
        chunk.columns = [str(column).strip() for column in chunk.columns]
        if attack_ratio is None:
            selected_indices = range(len(chunk))
        else:
            assert label_name is not None
            assert attack_quotas is not None and benign_quotas is not None
            labels = (
                chunk[label_name]
                .fillna("BENIGN")
                .astype(str)
                .str.strip()
                .str.upper()
            )
            local_labels = labels.reset_index(drop=True)
            attack_positions = [
                int(index) for index in local_labels.index[
                    local_labels.ne("BENIGN")
                ]
            ]
            benign_positions = [
                int(index) for index in local_labels.index[
                    local_labels.eq("BENIGN")
                ]
            ]
            attack_keep = attack_quotas[chunk_index]
            benign_keep = benign_quotas[chunk_index]
            seed = f"{csv_path.resolve()}:{chunk_index}:{attack_ratio}"
            kept_attacks = (
                set(random.Random(f"{seed}:attack").sample(
                    attack_positions, attack_keep
                ))
                if attack_keep < len(attack_positions)
                else set(attack_positions)
            )
            kept_benign = (
                set(random.Random(f"{seed}:benign").sample(
                    benign_positions, benign_keep
                ))
                if benign_keep < len(benign_positions)
                else set(benign_positions)
            )
            selected_indices = sorted(kept_attacks | kept_benign)

        records = chunk.to_dict("records")
        for index in selected_indices:
            record = records[index]
            event = row_to_event(
                record,
                capture_file=csv_path.name,
                row_index=absolute_index + index,
                demo_label=demo_label,
            )
            if event is not None:
                yield event
        absolute_index += len(chunk)


class EventProducer:
    """Rate-limited, gracefully-stoppable producer with statistics logging.

    ``client`` only needs ``.send(topic, key=..., value=...)`` and
    ``.flush()``; pass a ``kafka.KafkaProducer`` in production or a fake in
    tests.
    """

    def __init__(
        self,
        client: Any,
        *,
        topic: str = DEFAULT_TOPIC,
        events_per_second: float = 0.0,
        stats_interval_seconds: float = 10.0,
        flush_every: int = 500,
        stop_event: threading.Event | None = None,
    ) -> None:
        self.client = client
        self.topic = topic
        self.events_per_second = max(0.0, float(events_per_second))
        self.stats_interval_seconds = float(stats_interval_seconds)
        self.flush_every = int(flush_every)
        self._stop_event = stop_event or threading.Event()
        self._sent = 0
        self._failed = 0
        self._started = time.monotonic()
        self._last_stats = self._started

    @property
    def stop_requested(self) -> bool:
        return self._stop_event.is_set()

    def request_stop(self) -> None:
        self._stop_event.set()

    def send_event(self, event: NetworkEvent) -> bool:
        """Serialize and send one event. Returns False on send failure."""
        try:
            self.client.send(
                self.topic,
                key=event.src_ip.encode("utf-8"),
                value=event.model_dump_json().encode("utf-8"),
            )
            self._sent += 1
            return True
        except Exception:
            self._failed += 1
            logger.exception("Failed to send event %s", event.event_id)
            return False

    def produce(self, events: Iterable[NetworkEvent]) -> dict[str, int]:
        """Publish an event stream with optional rate limiting."""
        interval = (
            1.0 / self.events_per_second
            if self.events_per_second > 0
            else 0.0
        )
        deadline = time.monotonic()
        since_flush = 0
        for event in events:
            if self.stop_requested:
                logger.info("Stop requested; finishing producer")
                break
            self.send_event(event)
            since_flush += 1
            if since_flush >= self.flush_every:
                self._flush()
                since_flush = 0
            self._maybe_log_stats()
            if interval:
                deadline += interval
                delay = deadline - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                else:
                    deadline = time.monotonic()
        self._flush()
        return {
            "sent": self._sent,
            "failed": self._failed,
            "elapsed_seconds": round(time.monotonic() - self._started, 3),
        }

    def _flush(self) -> None:
        try:
            self.client.flush()
        except Exception:
            self._failed += self.flush_every
            logger.exception("Kafka flush failed")

    def _maybe_log_stats(self) -> None:
        now = time.monotonic()
        if now - self._last_stats < self.stats_interval_seconds:
            return
        elapsed = now - self._started
        rate = self._sent / elapsed if elapsed > 0 else 0.0
        logger.info(
            json.dumps({
                "event": "producer_stats",
                "sent": self._sent,
                "failed": self._failed,
                "events_per_second": round(rate, 2),
                "elapsed_seconds": round(elapsed, 1),
                "topic": self.topic,
            })
        )
        self._last_stats = now


def iter_dataset_events(
    data_dir: Path,
    *,
    patterns: list[str] | None = None,
    chunk_size: int = 10_000,
    attack_ratio: float | None = None,
    demo_label: str | None = None,
    loop: bool = False,
    max_events: int | None = None,
    stop_event: threading.Event | None = None,
) -> Iterator[NetworkEvent]:
    """Iterate events across CSV captures, optionally looping forever."""
    stop = stop_event or threading.Event()
    files = sorted(
        path
        for pattern in (patterns or ["*.csv"])
        for path in data_dir.glob(pattern)
        if path.is_file()
    )
    if not files:
        raise FileNotFoundError(f"No CSV captures found in {data_dir}")
    produced = 0
    while True:
        for path in files:
            if stop.is_set():
                return
            logger.info("Reading capture %s", path.name)
            for event in iter_csv_events(
                path,
                chunk_size=chunk_size,
                attack_ratio=attack_ratio,
                demo_label=demo_label,
            ):
                if stop.is_set():
                    return
                yield event
                produced += 1
                if max_events is not None and produced >= max_events:
                    return
        if not loop:
            return
        logger.info("Looping dataset from the first capture")


def kafka_client_options() -> dict[str, Any]:
    """Extra kafka-python client kwargs from the environment.

    Returns an empty dict for the default PLAINTEXT setup (local Compose).
    For managed brokers (Confluent/Redpanda Cloud) set
    ``KAFKA_SECURITY_PROTOCOL=SASL_SSL``, ``KAFKA_SASL_MECHANISM=PLAIN``,
    ``KAFKA_SASL_USERNAME``/``KAFKA_SASL_PASSWORD``, and optionally
    ``KAFKA_SSL_CHECK_HOSTNAME=false``.
    """
    protocol = (
        os.getenv("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT").strip().upper()
        or "PLAINTEXT"
    )
    if protocol == "PLAINTEXT":
        return {}
    options: dict[str, Any] = {
        "security_protocol": protocol,
        "sasl_mechanism": os.getenv("KAFKA_SASL_MECHANISM", "PLAIN"),
        "sasl_plain_username": os.getenv("KAFKA_SASL_USERNAME", ""),
        "sasl_plain_password": os.getenv("KAFKA_SASL_PASSWORD", ""),
    }
    if "SSL" in protocol:
        options["ssl_check_hostname"] = os.getenv(
            "KAFKA_SSL_CHECK_HOSTNAME", "true"
        ).strip().lower() in {"1", "true", "yes", "on"}
    return options


def kafka_producer_client(bootstrap: str, **kwargs: Any) -> Any:
    """Build a real KafkaProducer; imported lazily so tests need no broker."""
    from kafka import KafkaProducer

    options: dict[str, Any] = {
        "bootstrap_servers": bootstrap,
        "acks": "all",
        "retries": 5,
        "retry_backoff_ms": 500,
        "request_timeout_ms": 30_000,
        "key_serializer": lambda key: key,
        "value_serializer": lambda value: value,
    }
    options.update(kafka_client_options())
    options.update(kwargs)
    return KafkaProducer(**options)


def _install_signal_handlers(producer: EventProducer) -> None:
    def _handle(signum: int, _frame: Any) -> None:
        logger.info("Received signal %s; requesting graceful shutdown", signum)
        producer.request_stop()

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stream CICIDS2017 flows to Kafka network.events"
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_DATA_DIR,
        help="Directory containing CICIDS CSV captures",
    )
    parser.add_argument("--bootstrap", default=DEFAULT_BOOTSTRAP)
    parser.add_argument("--topic", default=DEFAULT_TOPIC)
    parser.add_argument(
        "--events-per-second",
        type=float,
        default=0.0,
        help="0 means unthrottled",
    )
    parser.add_argument("--chunk-size", type=int, default=10_000)
    parser.add_argument(
        "--attack-ratio",
        type=float,
        default=None,
        help="Target fraction of attack-labelled flows; labels are not emitted",
    )
    parser.add_argument("--loop", action="store_true")
    parser.add_argument("--max-events", type=int, default=None)
    parser.add_argument(
        "--events-jsonl",
        type=Path,
        default=None,
        help="Send prepared NetworkEvent JSONL without reading labels",
    )
    parser.add_argument(
        "--demo-label",
        default=None,
        help="Optional provenance label attached to each emitted event",
    )
    parser.add_argument("--stats-interval", type=float, default=10.0)
    parser.add_argument("--flush-every", type=int, default=500)
    parser.add_argument("--files", nargs="*", default=None,
                        help="Optional glob patterns relative to --data-dir")
    args = parser.parse_args(argv)
    if args.events_jsonl is not None and args.files:
        parser.error("--events-jsonl cannot be combined with --files")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    bootstrap = os.environ.get("KAFKA_BOOTSTRAP", args.bootstrap)

    try:
        client = kafka_producer_client(bootstrap)
    except Exception as exc:  # noqa: BLE001
        logger.error("Cannot connect to Kafka at %s: %s", bootstrap, exc)
        return 2

    stop_event = threading.Event()
    producer = EventProducer(
        client,
        topic=args.topic,
        events_per_second=args.events_per_second,
        stats_interval_seconds=args.stats_interval,
        flush_every=args.flush_every,
        stop_event=stop_event,
    )
    _install_signal_handlers(producer)

    try:
        if args.events_jsonl is not None:
            events = iter_event_jsonl(
                args.events_jsonl,
                max_events=args.max_events,
                stop_event=stop_event,
            )
        else:
            events = iter_dataset_events(
                args.data_dir,
                patterns=args.files,
                chunk_size=args.chunk_size,
                attack_ratio=args.attack_ratio,
                demo_label=args.demo_label,
                loop=args.loop,
                max_events=args.max_events,
                stop_event=stop_event,
            )
        stats = producer.produce(events)
    except FileNotFoundError as exc:
        logger.error("%s", exc)
        return 2
    finally:
        try:
            client.close()
        except Exception:
            logger.debug("Producer client close failed", exc_info=True)

    logger.info("Producer finished: %s", json.dumps(stats))
    return 0 if stats["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
