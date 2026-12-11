from __future__ import annotations

import logging
import threading
import uuid
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from detector import artifacts, routing
from detector.features import (
    ALL_DEST_WINDOW_FEATURE_NAMES,
    ALL_WINDOW_FEATURE_NAMES,
    DEST_WINDOW_RATIO_FEATURE_NAMES,
    SERVING_WINDOW_FEATURE_NAMES,
    StreamingDestinationWindowFeatures,
    StreamingSourceWindowFeatures,
    normalize_name,
)
from detector.model_input import model_input_for_estimator
from detector.validation import validate_flow_event

logger = logging.getLogger("detector.predict")

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "detector.joblib"

_DEST_WINDOW_KEYS = {
    normalize_name(name)
    for name in (
        *ALL_DEST_WINDOW_FEATURE_NAMES,
        *DEST_WINDOW_RATIO_FEATURE_NAMES,
    )
}
_SERVING_WINDOW_KEYS = {
    normalize_name(name) for name in SERVING_WINDOW_FEATURE_NAMES
}


class Detector:
    """Two-stage CICIDS detector with a dictionary-compatible predict interface.

    Artifact safety: when ``verify_artifacts`` is true (default) the bundle is
    only loaded through ``detector.artifacts.load_verified_bundle``, which
    refuses missing manifests and SHA-256 mismatches. Inference failures fall
    back to the calibrated flow-rule detector stored in the bundle — never to
    silence and never to automatic blocking.
    """

    def __init__(
        self,
        model_path: Path = MODEL_PATH,
        *,
        verify_artifacts: bool = True,
        dlq: Any | None = None,
        window_store: StreamingSourceWindowFeatures | None = None,
        destination_window_store: StreamingDestinationWindowFeatures | None = None,
        drift_observer: Any | None = None,
    ):
        self.model_path = Path(model_path)
        self.verify_artifacts = verify_artifacts
        self.dlq = dlq
        self.drift_observer = drift_observer
        self.bundle: dict[str, Any] | None = None
        self.artifact_verified = False
        self.degraded = False
        self.degraded_reason: str | None = None
        self._standalone_rules: Any | None = None
        self._source_windows = window_store or StreamingSourceWindowFeatures()
        self._destination_windows = (
            destination_window_store or StreamingDestinationWindowFeatures()
        )
        self._source_windows_lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        if not self.model_path.exists():
            self.degraded = True
            self.degraded_reason = "model_file_missing"
            self._load_standalone_rules()
            return
        try:
            if self.verify_artifacts:
                self.bundle = artifacts.load_verified_bundle(self.model_path)
                self.artifact_verified = True
            else:
                self.bundle = joblib.load(self.model_path)
        except Exception as exc:  # noqa: BLE001 - fail-safe path is intentional
            self.bundle = None
            self.degraded = True
            self.degraded_reason = f"artifact_load_failed: {exc}"
            logger.error("Detector artifact failed verification/load: %s", exc)
            self._load_standalone_rules()

    def _load_standalone_rules(self) -> None:
        """Last-resort calibrated rules when the main artifact cannot load."""
        rules_path = self.model_path.with_name("flow_rules.joblib")
        if not rules_path.exists():
            return
        try:
            if self.verify_artifacts:
                bundle = artifacts.load_verified_bundle(rules_path)
            else:
                bundle = joblib.load(rules_path)
            self._standalone_rules = bundle.get("flow_rule_detector")
        except Exception as exc:  # noqa: BLE001
            logger.error("Rules artifact failed verification/load: %s", exc)

    # -- public API ---------------------------------------------------------

    def predict(self, event: dict[str, Any]) -> dict[str, Any]:
        correlation_id = str(
            event.get("correlation_id") or uuid.uuid4()
        ) if isinstance(event, dict) else str(uuid.uuid4())
        base = {
            "available": False,
            "correlation_id": correlation_id,
            "model_version": (
                self.bundle.get("model_version") if self.bundle else None
            ),
            "artifact_verified": self.artifact_verified,
            "degraded": self.degraded,
        }
        if not isinstance(event, dict):
            return {**base, "reason": "event_not_a_mapping"}
        if self.bundle is None:
            return self._rules_only(event, base, "model_not_loaded")

        bundle = self.bundle or {}
        input_names = [
            name for name in bundle.get("feature_names", [])
            if not (
                normalize_name(name).startswith(("window", "ratio"))
                or normalize_name(name) in _DEST_WINDOW_KEYS
            )
        ]
        validation = validate_flow_event(event, feature_names=input_names)
        if not validation.ok:
            if validation.poison and self.dlq is not None:
                try:
                    self.dlq.publish({
                        "correlation_id": correlation_id,
                        "reason": "; ".join(validation.errors),
                        "event": event,
                    })
                except Exception:
                    logger.exception("DLQ publish failed")
            logger.warning(
                "Skipped malformed event correlation_id=%s errors=%s",
                correlation_id, validation.errors,
            )
            return {
                **base,
                "reason": "malformed_event",
                "errors": validation.errors,
                "poison": validation.poison,
            }

        try:
            early, pending = self._prepare_validated(
                event, validation.features, base
            )
            if early is not None:
                return early
            return self._score_pending_batch([pending])[0]
        except Exception as exc:
            logger.exception(
                "Inference failed correlation_id=%s", correlation_id
            )
            self.degraded = True
            if self.degraded_reason is None:
                self.degraded_reason = f"inference_error: {exc}"
            return self._rules_only(event, base, "inference_error", exc)

    def predict_batch(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Micro-batched predict: ordered per-event prep, batched inference.

        Phase A (sequential, per event): schema validation, past-only window
        observation and feature-row construction — all stateful work stays in
        input order, preserving per-source ordering. Phase B batches the pure
        model math (preprocessor transform, binary/family/isolation scoring,
        calibration) across all prepared rows at once. Events that fail
        validation or feature assembly get the same early results ``predict``
        would return; a batch-scoring failure degrades each pending row
        individually through the rules-only path rather than failing the
        batch.
        """
        if not events:
            return []
        if self.bundle is None:
            # Degraded/rules-only serving: no model math to batch.
            return [self.predict(event) for event in events]

        bundle = self.bundle
        input_names = [
            name for name in bundle.get("feature_names", [])
            if not (
                normalize_name(name).startswith(("window", "ratio"))
                or normalize_name(name) in _DEST_WINDOW_KEYS
            )
        ]
        results: list[dict[str, Any] | None] = [None] * len(events)
        pendings: list[tuple[int, dict[str, Any]]] = []

        for index, event in enumerate(events):
            correlation_id = str(
                event.get("correlation_id") or uuid.uuid4()
            ) if isinstance(event, dict) else str(uuid.uuid4())
            base = {
                "available": False,
                "correlation_id": correlation_id,
                "model_version": bundle.get("model_version"),
                "artifact_verified": self.artifact_verified,
                "degraded": self.degraded,
            }
            try:
                if not isinstance(event, dict):
                    results[index] = {**base, "reason": "event_not_a_mapping"}
                    continue
                validation = validate_flow_event(event, feature_names=input_names)
                if not validation.ok:
                    if validation.poison and self.dlq is not None:
                        try:
                            self.dlq.publish({
                                "correlation_id": correlation_id,
                                "reason": "; ".join(validation.errors),
                                "event": event,
                            })
                        except Exception:
                            logger.exception("DLQ publish failed")
                    logger.warning(
                        "Skipped malformed event correlation_id=%s errors=%s",
                        correlation_id, validation.errors,
                    )
                    results[index] = {
                        **base,
                        "reason": "malformed_event",
                        "errors": validation.errors,
                        "poison": validation.poison,
                    }
                    continue
                early, pending = self._prepare_validated(
                    event, validation.features, base
                )
                if early is not None:
                    results[index] = early
                else:
                    pendings.append((index, pending))
            except Exception as exc:
                logger.exception(
                    "Batch prepare failed correlation_id=%s", correlation_id
                )
                self.degraded = True
                if self.degraded_reason is None:
                    self.degraded_reason = f"inference_error: {exc}"
                results[index] = self._rules_only(
                    event if isinstance(event, dict) else {},
                    base, "inference_error", exc,
                )

        if pendings:
            try:
                scored = self._score_pending_batch(
                    [pending for _, pending in pendings]
                )
                for (index, _), result in zip(pendings, scored):
                    results[index] = result
            except Exception:
                logger.exception("Batched inference failed; retrying per event")
                for index, pending in pendings:
                    try:
                        results[index] = self._score_pending_batch(
                            [pending]
                        )[0]
                    except Exception as row_exc:
                        logger.exception(
                            "Inference failed correlation_id=%s",
                            pending["base"].get("correlation_id"),
                        )
                        self.degraded = True
                        if self.degraded_reason is None:
                            self.degraded_reason = (
                                f"inference_error: {row_exc}"
                            )
                        results[index] = self._rules_only(
                            pending["event"], pending["base"],
                            "inference_error", row_exc,
                        )
        return results  # type: ignore[return-value]

    def health(self) -> dict[str, Any]:
        return {
            "status": "degraded" if self.degraded else "ok",
            "degraded_reason": self.degraded_reason,
            "model_version": (
                self.bundle.get("model_version") if self.bundle else None
            ),
            "artifact_verified": self.artifact_verified,
            "window_store_sources": self._source_windows.state_count(),
            "window_store_evicted": self._source_windows.evicted_states,
            "window_store_destinations": self._destination_windows.state_count(),
            "window_store_dest_evicted": self._destination_windows.evicted_states,
            "dlq_count": getattr(self.dlq, "count", 0),
        }

    # -- internals ----------------------------------------------------------

    def _window_features(
        self, normalized: dict[str, Any]
    ) -> dict[str, float] | dict[str, Any]:
        aliases = {
            "source_ip": ("sourceip", "srcip"),
            "destination_ip": ("destinationip", "dstip"),
            "destination_port": ("destinationport", "dstport"),
            "timestamp": ("timestamp",),
            "duration_us": ("flowduration",),
            "forward_packets": ("totalfwdpackets",),
            "backward_packets": ("totalbackwardpackets",),
            "forward_bytes": ("totallengthoffwdpackets", "subflowfwdbytes"),
            "backward_bytes": ("totallengthofbwdpackets", "subflowbwdbytes"),
            "rst_flag_count": ("rstflagcount",),
            "syn_flag_count": ("synflagcount",),
            "ack_flag_count": ("ackflagcount",),
        }
        metadata: dict[str, Any] = {}
        missing = []
        for name, candidates in aliases.items():
            found = next(
                (normalized[candidate] for candidate in candidates
                 if candidate in normalized),
                None,
            )
            if found is None:
                missing.append(name)
            else:
                metadata[name] = found
        if missing:
            return {
                "available": False,
                "reason": "window_metadata_incomplete",
                "missing_fields": missing,
            }
        bundle_names = (self.bundle or {}).get("feature_names", [])
        need_dest = any(
            normalize_name(name) in _DEST_WINDOW_KEYS for name in bundle_names
        )
        try:
            with self._source_windows_lock:
                window_values = self._source_windows.observe(metadata)
                dest_window_values = (
                    self._destination_windows.observe(metadata)
                    if need_dest else None
                )
        except ValueError as exc:
            return {
                "available": False,
                "reason": "invalid_window_flow",
                "detail": str(exc),
            }
        window_by_name = dict(
            zip(ALL_WINDOW_FEATURE_NAMES, window_values.tolist())
        )
        window_by_name["window_ports_per_flow"] = (
            window_values[1] / window_values[0]
            if window_values[0] > 0 else 0.0
        )
        window_by_name["window_hosts_per_flow"] = (
            window_values[2] / window_values[0]
            if window_values[0] > 0 else 0.0
        )
        if dest_window_values is not None:
            dest_by_name = dict(
                zip(ALL_DEST_WINDOW_FEATURE_NAMES, dest_window_values.tolist())
            )
            dest_by_name["dest_window_ports_per_flow"] = (
                dest_window_values[1] / dest_window_values[0]
                if dest_window_values[0] > 0 else 0.0
            )
            dest_by_name["dest_window_sources_per_flow"] = (
                dest_window_values[2] / dest_window_values[0]
                if dest_window_values[0] > 0 else 0.0
            )
            window_by_name.update(dest_by_name)
        return {
            normalize_name(name): value
            for name, value in window_by_name.items()
        }

    def _build_row(
        self, normalized: dict[str, Any]
    ) -> tuple[list[float], float] | dict[str, Any]:
        feature_names = self.bundle["feature_names"]
        row_values: list[float] = []
        found = 0
        for name in feature_names:
            key = normalize_name(name)
            value = normalized.get(key)
            if value is None:
                value = self._ratio_value(key, normalized)
                if value is not None:
                    found += 1
            else:
                found += 1
            try:
                row_values.append(
                    float(value) if value is not None else float("nan")
                )
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Feature {name!r} must be numeric") from exc
        coverage = found / max(1, len(feature_names))
        if coverage < 0.5:
            return {
                "available": False,
                "reason": "feature_vector_incomplete",
                "feature_coverage": coverage,
            }
        return row_values, coverage

    def _rules_frame(self, normalized: dict[str, Any]) -> pd.DataFrame:
        needed = (
            "window_flow_count",
            "window_distinct_dst_ports",
            "window_distinct_dst_ips",
            "window_short_flow_share",
            "window_syn_only_flow_count",
            "window_same_service_flow_count",
            "flow_duration",
            "syn_flag_count",
            "ack_flag_count",
        )
        row = {
            name: float(normalized.get(normalize_name(name), 0.0) or 0.0)
            for name in needed
        }
        return pd.DataFrame([row])

    def _rules_only(
        self,
        event: dict[str, Any],
        base: dict[str, Any],
        reason: str,
        exc: Exception | None = None,
    ) -> dict[str, Any]:
        """Degraded path: calibrated flow rules only. Never silent, never blocking."""
        result = {
            **base,
            "available": True,
            "degraded": True,
            "degraded_reason": self.degraded_reason or reason,
            "serving_mode": "rules_only",
            "reason": reason,
        }
        if exc is not None:
            result["error"] = str(exc)
        rule_detector = (
            (self.bundle or {}).get("flow_rule_detector")
            or self._standalone_rules
        )
        if rule_detector is None:
            result.update({
                "available": False,
                "reason": "rules_fallback_unavailable",
            })
            return result
        try:
            event_features = event.get("features", event)
            features = dict(event)
            if isinstance(event_features, dict):
                features.update(event_features)
            normalized = {
                normalize_name(name): value
                for name, value in features.items()
                if value is not None
            }
            window_names = _SERVING_WINDOW_KEYS
            bundle_names = (self.bundle or {}).get("feature_names", [])
            if any(
                normalize_name(name) in window_names
                for name in bundle_names
            ):
                window = self._window_features(normalized)
                if isinstance(window, dict) and "available" in window:
                    # Window metadata missing: rules still run on raw fields.
                    pass
                elif isinstance(window, dict):
                    normalized.update(window)
            frame = self._rules_frame(normalized)
            predictions = rule_detector.predict(frame)
            fired = predictions.fired_rules[0]
            result.update({
                "threat_class": str(predictions.labels[0]),
                "is_attack": bool(predictions.scores[0] > 0),
                "attack_family": (
                    str(predictions.labels[0])
                    if predictions.scores[0] > 0 else None
                ),
                "confidence": float(predictions.scores[0]),
                "fired_rules": list(fired),
                "attack_probability": None,
                "attack_threshold": None,
            })
        except Exception as rule_exc:
            logger.exception("Rules fallback failed")
            result.update({
                "available": False,
                "reason": "rules_fallback_failed",
                "error": str(rule_exc),
            })
        return result

    def _prepare_validated(
        self,
        event: dict[str, Any],
        validated_features: dict[str, Any],
        base: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        features = dict(event)
        features.update(validated_features)
        normalized = {
            normalize_name(name): value
            for name, value in features.items()
            if value is not None
        }
        feature_names = self.bundle["feature_names"]
        window_names = _SERVING_WINDOW_KEYS
        if any(normalize_name(name) in window_names for name in feature_names):
            window = self._window_features(normalized)
            if "available" in window:
                return {**base, **window}, None
            normalized.update(window)

        built = self._build_row(normalized)
        if isinstance(built, dict):
            return {**base, **built}, None
        row_values, coverage = built
        return None, {
            "event": event,
            "base": base,
            "row_values": row_values,
            "coverage": coverage,
        }

    def _score_pending_batch(
        self, pending: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        if not pending:
            return []
        bundle = self.bundle
        if bundle is None:
            raise RuntimeError("Cannot score without a detector bundle")
        transformed = bundle["preprocessor"].transform(
            np.asarray(
                [item["row_values"] for item in pending],
                dtype=np.float32,
            )
        )
        selected_names = list(
            getattr(
                bundle["preprocessor"],
                "feature_names_",
                bundle["feature_names"],
            )
        )
        ensemble_members = bundle.get("binary_models")
        if ensemble_members:
            member_scores = []
            for member in ensemble_members:
                member_model = member["model"]
                member_values = model_input_for_estimator(
                    member_model, transformed, selected_names
                )
                member_classes = list(member_model.classes_)
                if "attack" not in member_classes:
                    raise ValueError(
                        f"Binary model has no attack class: {member_classes}"
                    )
                member_scores.append(
                    member_model.predict_proba(member_values)[
                        :, member_classes.index("attack")
                    ]
                )
            raw_scores = np.mean(member_scores, axis=0)
        else:
            model = bundle["binary_model"]
            model_kind = bundle["binary_model_kind"]
            model_values = model_input_for_estimator(
                model, transformed, selected_names
            )
            if model_kind == "isolation_forest":
                raw_scores = -model.score_samples(model_values)
            else:
                classes = list(model.classes_)
                if "attack" not in classes:
                    raise ValueError(f"Binary model has no attack class: {classes}")
                raw_scores = model.predict_proba(model_values)[
                    :, classes.index("attack")
                ]
        raw_scores = np.asarray(raw_scores, dtype=np.float64).reshape(-1)
        probabilities = bundle["binary_calibrator"].predict_proba(
            raw_scores.reshape(-1, 1)
        )[:, 1]
        isolation_model = bundle["isolation_model"]
        isolation_values = model_input_for_estimator(
            isolation_model, transformed, selected_names
        )
        isolation_scores = -isolation_model.score_samples(isolation_values)
        points = bundle.get("operating_points") or {}
        hp = points.get("high_precision") or {}
        hr = points.get("high_recall") or {}
        threshold = float(
            hp.get("threshold", bundle["binary_threshold"])
        )
        high_recall_threshold = hr.get("threshold")
        attack_flags = probabilities >= threshold
        high_recall_flags = (
            probabilities >= float(high_recall_threshold)
            if high_recall_threshold is not None else attack_flags
        )
        attack_indices = np.flatnonzero(attack_flags)
        family_labels = np.empty(len(pending), dtype=object)
        family_labels[:] = None
        family_confidences = np.zeros(len(pending), dtype=np.float64)
        if len(attack_indices):
            labels, family_confidences_for_attacks = routing.family_confidence(
                bundle, transformed[attack_indices]
            )
            family_labels[attack_indices] = labels
            family_confidences[attack_indices] = (
                family_confidences_for_attacks
            )

        results = []
        for index, item in enumerate(pending):
            attack_probability = float(probabilities[index])
            is_attack = bool(attack_flags[index])
            isolation_score = float(isolation_scores[index])
            confidence = (
                float(family_confidences[index])
                if is_attack else 1.0 - attack_probability
            )
            attack_family = None
            threat_class = "benign"
            if is_attack:
                family_confidence = float(family_confidences[index])
                policy_id = (bundle.get("unknown_routing") or {}).get(
                    "policy_id"
                )
                if policy_id == routing.ROUTING_POLICY:
                    is_unknown = family_confidence < float(
                        bundle["unknown_family_confidence"]
                    )
                else:
                    is_unknown = (
                        family_confidence
                        < float(bundle["unknown_family_confidence"])
                        or isolation_score
                        >= float(bundle["isolation_threshold"])
                    )
                attack_family = (
                    "UNKNOWN_ANOMALY"
                    if is_unknown else str(family_labels[index])
                )
                threat_class = attack_family
            if self.drift_observer is not None:
                try:
                    self.drift_observer.observe(
                        feature_names=selected_names,
                        values=np.asarray(
                            transformed[index], dtype=np.float64
                        ),
                        score=attack_probability,
                    )
                except Exception:
                    logger.exception("Drift observer failed")
            results.append({
                **item["base"],
                "available": True,
                "degraded": False,
                "serving_mode": "full_model",
                "threat_class": threat_class,
                "attack_family": attack_family,
                "is_attack": is_attack,
                "is_attack_high_recall": bool(high_recall_flags[index]),
                "confidence": float(confidence),
                "feature_coverage": item["coverage"],
                "attack_probability": attack_probability,
                "raw_score": float(raw_scores[index]),
                "attack_threshold": threshold,
                "high_recall_threshold": (
                    float(high_recall_threshold)
                    if high_recall_threshold is not None else None
                ),
                "operating_points": {
                    name: {
                        "threshold": point.get("threshold"),
                        "oof_recall": point.get("oof_recall"),
                        "oof_false_positive_rate": point.get(
                            "oof_false_positive_rate"
                        ),
                    }
                    for name, point in points.items()
                    if isinstance(point, dict)
                },
                "isolation_score": isolation_score,
                "isolation_diagnostic_only": True,
            })
        return results

    def _predict_validated(
        self,
        event: dict[str, Any],
        validated_features: dict[str, Any],
        base: dict[str, Any],
    ) -> dict[str, Any]:
        early, pending = self._prepare_validated(
            event, validated_features, base
        )
        if early is not None:
            return early
        return self._score_pending_batch([pending])[0]

    @staticmethod
    def _ratio_value(key: str, features: dict[str, Any]) -> float | None:
        pairs = {
            "ratiofwdbwdpackets": ("totalfwdpackets", "totalbackwardpackets"),
            "ratiofwdbwdbytes": ("totallengthoffwdpackets", "totallengthofbwdpackets"),
            "ratiofwdbytesperpacket": ("totallengthoffwdpackets", "totalfwdpackets"),
            "ratiobwdbytesperpacket": ("totallengthofbwdpackets", "totalbackwardpackets"),
            "ratiosynack": ("synflagcount", "ackflagcount"),
        }
        operands = pairs.get(key)
        if key == "ratioflagactivity":
            flags = ("finflagcount", "synflagcount", "ackflagcount", "rstflagcount")
            if any(name not in features for name in flags):
                return None
            try:
                total = sum(abs(float(features[name])) for name in flags)
            except (TypeError, ValueError):
                return None
            return total / (total + 1.0)
        if operands is None or any(name not in features for name in operands):
            return None
        try:
            numerator, denominator = (float(features[name]) for name in operands)
        except (TypeError, ValueError):
            return None
        return numerator / (abs(denominator) + 1.0)


_default_detector: Detector | None = None


def predict_event(event: dict[str, Any]) -> dict[str, Any]:
    global _default_detector
    if _default_detector is None:
        _default_detector = Detector()
    return _default_detector.predict(event)
