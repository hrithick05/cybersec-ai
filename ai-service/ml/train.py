from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
)
from sklearn.model_selection import train_test_split
import joblib
from lightgbm import LGBMClassifier

from simulation.scenarios import THREAT_CLASSES, generate_events

FEATURE_NAMES = ["packet_count", "byte_count", "syn_count", "ack_count"]
NON_FEATURE_COLUMNS = {
    "flowid", "sourceip", "destinationip", "timestamp", "label",
    "attackcat", "attack", "category", "class", "traffic",
}


FEATURE_ALIASES = {
    "packet_count": (
        ("Total Fwd Packets", "Total Backward Packets"),
        ("tot_pkts", "TotPkts"),
        ("spkts", "dpkts"),
    ),
    "byte_count": (
        ("Total Length of Fwd Packets", "Total Length of Bwd Packets"),
        ("Tot Bytes", "TotBytes"),
        ("sbytes", "dbytes"),
    ),
    "syn_count": (("SYN Flag Count",), ("syn_flag",), ("SYN",)),
    "ack_count": (("ACK Flag Count",), ("ack_flag",), ("ACK",)),
}

MAX_ROWS_PER_CLASS = 12000
CHUNK_SIZE = 50000


def normalize_column_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).replace("\ufeff", "").lower())


def find_label_column(frame: pd.DataFrame) -> str | None:
    columns = {normalize_column_name(str(column)): str(column) for column in frame.columns}
    for candidate in ("attackcat", "label", "detailedlabel", "attack", "category", "class", "traffic"):
        if candidate in columns:
            return columns[candidate]
    return None


def map_label(raw_label: object) -> str | None:
    text = str(raw_label).strip().lower()
    compact = normalize_column_name(text)
    if compact in {"0", "benign", "normal", "background"}:
        return "benign"
    if not compact or compact in {"nan", "none"}:
        return None
    if any(token in compact for token in ("patator", "bruteforce", "passwordspray", "credentialstuff")):
        return "brute_force"
    if any(token in compact for token in ("ddos", "dos", "denialofservice", "slowloris", "goldeneye", "hulk")):
        return "dos_ddos"
    if any(token in compact for token in ("webattack", "sqlinjection", "sqli", "xss", "crosssitescripting")):
        return "web_injection"
    if "portscan" in compact or compact == "scan":
        return "port_scan"
    if "bot" in compact or "botnet" in compact:
        return "botnet_iot"
    if "heartbleed" in compact or "exploit" in compact or "shellcode" in compact:
        return "known_exploit"
    return "other_attack"


def _extract_features(frame: pd.DataFrame) -> pd.DataFrame:
    columns = {normalize_column_name(column): column for column in frame.columns}
    extracted: dict[str, pd.Series] = {}
    for feature_name, alternatives in FEATURE_ALIASES.items():
        selected: tuple[str, ...] = ()
        for aliases in alternatives:
            if all(normalize_column_name(alias) in columns for alias in aliases):
                selected = aliases
                break
        if selected:
            values = [
                pd.to_numeric(frame[columns[normalize_column_name(alias)]], errors="coerce")
                for alias in selected
            ]
            combined = values[0]
            for value in values[1:]:
                combined = combined + value
            extracted[feature_name] = combined
        else:
            extracted[feature_name] = pd.Series(0.0, index=frame.index)
    return pd.DataFrame(extracted, index=frame.index)


def _dataset_feature_columns(frame: pd.DataFrame) -> tuple[list[str], list[str]]:
    source_columns: list[str] = []
    feature_names: list[str] = []
    used_names: set[str] = set()
    for column in frame.columns:
        if normalize_column_name(column) in NON_FEATURE_COLUMNS:
            continue
        canonical = re.sub(r"[^a-z0-9]+", "_", str(column).strip().lower()).strip("_")
        if canonical and canonical not in used_names:
            source_columns.append(str(column).strip())
            feature_names.append(canonical)
            used_names.add(canonical)
    return source_columns, feature_names


def _extract_dataset_features(frame: pd.DataFrame, source_columns: list[str]) -> pd.DataFrame:
    columns = {str(column).strip(): column for column in frame.columns}
    extracted: dict[str, pd.Series] = {}
    for source_column in source_columns:
        canonical = re.sub(r"[^a-z0-9]+", "_", source_column.strip().lower()).strip("_")
        actual_column = columns.get(source_column)
        if actual_column is not None:
            extracted[canonical] = pd.to_numeric(frame[actual_column], errors="coerce")
        else:
            extracted[canonical] = pd.Series(0.0, index=frame.index)
    return pd.DataFrame(extracted, index=frame.index)


def _append_bounded(
    samples: dict[str, list[np.ndarray]],
    label: str,
    values: np.ndarray,
    rng: np.random.Generator,
    feature_count: int,
) -> None:
    existing = samples.get(label, [])
    pool = np.concatenate((np.asarray(existing).reshape((-1, feature_count)), values), axis=0)
    if len(pool) > MAX_ROWS_PER_CLASS:
        pool = pool[rng.choice(len(pool), MAX_ROWS_PER_CLASS, replace=False)]
    samples[label] = list(pool)


def load_real_dataset(root: Path) -> dict[str, Any] | None:
    csv_files = sorted(root.rglob("*.csv"))
    if not csv_files:
        return None

    # Keep duplicate basename copies in the same split; hold out whole capture-day files.
    basenames = sorted({path.name.casefold() for path in csv_files})
    heldout_files = set(basenames[-max(1, round(len(basenames) * 0.2)):])
    remaining_files = [name for name in basenames if name not in heldout_files]
    thursday_files = {name for name in remaining_files if "thursday" in name}
    if thursday_files:
        validation_files = thursday_files
    elif len(remaining_files) > 1:
        validation_files = {remaining_files[-1]}
    else:
        validation_files = set()
    samples_by_split: dict[str, dict[str, list[np.ndarray]]] = {
        "train": {}, "validation": {}, "test": {}
    }
    row_counts: dict[str, int] = {}
    data_hash = hashlib.sha256()
    rng = np.random.default_rng(42)
    readable_files: list[str] = []
    load_errors: list[str] = []
    selected_columns: list[str] | None = None
    feature_names: list[str] | None = None
    for csv_file in csv_files:
        try:
            print(f"Reading {csv_file.relative_to(root)}", file=sys.stderr, flush=True)
            header = pd.read_csv(csv_file, nrows=0, encoding="cp1252")
            label_column = find_label_column(header)
            if label_column is None:
                load_errors.append(f"{csv_file.relative_to(root)}: no supported label column")
                continue
            if selected_columns is None:
                selected_columns, feature_names = _dataset_feature_columns(header)
                if not selected_columns:
                    load_errors.append(f"{csv_file.relative_to(root)}: no usable features")
                    continue
            basename = csv_file.name.casefold()
            if basename in heldout_files:
                file_split = "test"
            elif basename in validation_files:
                file_split = "validation"
            else:
                file_split = "train"
            row_counts[str(csv_file.relative_to(root))] = 0
            for chunk in pd.read_csv(
                csv_file,
                chunksize=CHUNK_SIZE,
                low_memory=False,
                encoding="cp1252",
            ):
                chunk_label_column = find_label_column(chunk)
                if chunk_label_column is None:
                    continue
                labels = chunk[chunk_label_column].map(map_label)
                features = _extract_dataset_features(chunk, selected_columns)
                features.replace([np.inf, -np.inf], np.nan, inplace=True)
                features.fillna(0.0, inplace=True)
                data_hash.update(
                    pd.util.hash_pandas_object(
                        features.assign(__label__=labels), index=False
                    ).values.tobytes()
                )
                row_counts[str(csv_file.relative_to(root))] += len(chunk)
                for label in labels.dropna().unique():
                    mask = labels == label
                    _append_bounded(
                        samples_by_split[file_split],
                        str(label),
                        features.loc[mask].to_numpy(dtype=np.float64),
                        rng,
                        len(feature_names),
                    )
            if row_counts[str(csv_file.relative_to(root))] > 0:
                readable_files.append(str(csv_file.relative_to(root)))
            else:
                load_errors.append(f"{csv_file.relative_to(root)}: no rows processed")
        except (OSError, ValueError, pd.errors.ParserError, UnicodeDecodeError) as exc:
            load_errors.append(
                f"{csv_file.relative_to(root)}: {type(exc).__name__}: {exc}"
            )
            continue
    if not readable_files or not samples_by_split["train"] or not samples_by_split["test"]:
        return None

    def unpack(split: str) -> tuple[np.ndarray, np.ndarray]:
        sampled = samples_by_split[split]
        x_parts, y_parts = [], []
        for label, rows in sorted(sampled.items()):
            if rows:
                values = np.asarray(rows, dtype=np.float64)
                x_parts.append(values)
                y_parts.extend([label] * len(values))
        return np.concatenate(x_parts), np.asarray(y_parts)

    x_train, y_train = unpack("train")
    if samples_by_split["validation"]:
        x_validation, y_validation = unpack("validation")
    else:
        x_validation, y_validation = np.empty((0, len(feature_names or []))), np.asarray([])
    x_test, y_test = unpack("test")
    return {
        "x_train": x_train,
        "y_train": y_train,
        "x_validation": x_validation,
        "y_validation": y_validation,
        "x_test": x_test,
        "y_test": y_test,
        "classes": sorted(set(y_train.tolist()) | set(y_test.tolist())),
        "training_data_hash": data_hash.hexdigest(),
        "files": readable_files,
        "rows_by_file": row_counts,
        "load_errors": load_errors,
        "feature_names": feature_names or [],
        "split": f"file holdout: {', '.join(sorted(heldout_files))}",
        "validation_split": f"file validation: {', '.join(sorted(validation_files))}",
    }


def build_training_rows(samples_per_class: int = 50) -> tuple[np.ndarray, np.ndarray, list[str], str]:
    rows: list[list[float]] = []
    labels: list[str] = []
    labels_for_hash: list[str] = []
    for threat_class, _ in THREAT_CLASSES:
        for index in range(samples_per_class):
            event = generate_events(threat_class, seed=1000 + index)[0]
            features = event["features"]
            rows.append([features[name] for name in FEATURE_NAMES])
            labels.append(threat_class)
            labels_for_hash.append(threat_class)
    x = np.asarray(rows, dtype=np.float64)
    y = np.asarray(labels)
    data_hash = hashlib.sha256(json.dumps(labels_for_hash).encode("utf-8")).hexdigest()
    return x, y, list(dict.fromkeys(labels)), data_hash


def train() -> dict[str, Any]:
    root = Path(__file__).resolve().parents[2]
    model_dir = root / "models"
    model_dir.mkdir(parents=True, exist_ok=True)

    real = load_real_dataset(root / "data")
    if real is not None:
        x_train, y_train = real["x_train"], real["y_train"]
        x_validation, y_validation = real["x_validation"], real["y_validation"]
        x_test, y_test = real["x_test"], real["y_test"]
        classes = sorted(set(y_train.tolist()) | set(y_test.tolist()))
        feature_names = real["feature_names"]
        data_hash = real["training_data_hash"]
        dataset_name = "CICIDS2017 CSV files from data/MachineLearningCVE and data/TrafficLabelling"
        split_name = real["split"]
        x_all = np.concatenate((x_train, x_test))
        x_all = np.concatenate((x_all, x_validation))
        y_all = np.concatenate((y_train, y_test))
        y_all = np.concatenate((y_all, y_validation))
    else:
        x_all, y_all, classes, data_hash = build_training_rows()
        feature_names = FEATURE_NAMES
        x_train, x_test, y_train, y_test = train_test_split(
            x_all, y_all, test_size=0.25, random_state=42, stratify=y_all
        )
        x_train, x_validation, y_train, y_validation = train_test_split(
            x_train, y_train, test_size=0.2, random_state=17, stratify=y_train
        )
        x_all = np.concatenate((x_train, x_validation, x_test))
        y_all = np.concatenate((y_train, y_validation, y_test))
        dataset_name = "deterministic synthetic AegisMesh scenarios"
        split_name = "stratified 75/25"

    supported_test_classes = sorted(set(y_test.tolist()) & set(y_train.tolist()))
    supported_validation_classes = sorted(set(y_validation.tolist()) & set(y_train.tolist()))
    candidates = {
        "RandomForestClassifier": RandomForestClassifier(
            n_estimators=300,
            class_weight="balanced_subsample",
            min_samples_leaf=2,
            max_features="sqrt",
            random_state=42,
            n_jobs=-1,
        ),
        "ExtraTreesClassifier": ExtraTreesClassifier(
            n_estimators=300,
            class_weight="balanced",
            min_samples_leaf=2,
            max_features="sqrt",
            random_state=42,
            n_jobs=-1,
        ),
        "LGBMClassifier": LGBMClassifier(
            objective="multiclass",
            n_estimators=500,
            learning_rate=0.05,
            num_leaves=31,
            max_depth=-1,
            class_weight="balanced",
            subsample=0.85,
            colsample_bytree=0.85,
            reg_lambda=1.0,
            random_state=42,
            n_jobs=-1,
            verbosity=-1,
        ),
    }
    candidate_results: dict[str, dict[str, Any]] = {}
    fitted_candidates: dict[str, Any] = {}
    best_score = -1.0
    best_candidate_name = ""
    for candidate_name, candidate in candidates.items():
        candidate.fit(x_train, y_train)
        fitted_candidates[candidate_name] = candidate
        candidate_predictions = candidate.predict(x_validation)
        score = float(
            f1_score(
                y_validation,
                candidate_predictions,
                labels=supported_validation_classes,
                average="macro",
                zero_division=0,
            )
        )
        candidate_results[candidate_name] = {
            "validation_macro_f1": score,
            "validation_samples": int(len(y_validation)),
        }
        if score > best_score:
            best_score = score
            best_candidate_name = candidate_name
        print(f"{candidate_name} validation macro-F1: {score:.4f}", file=sys.stderr, flush=True)

    if not best_candidate_name:
        raise RuntimeError("No classifier candidate completed training.")
    selected_candidate_name = best_candidate_name
    extra_trees_score = candidate_results.get("ExtraTreesClassifier", {}).get(
        "validation_macro_f1", -1.0
    )
    lightgbm_score = candidate_results.get("LGBMClassifier", {}).get(
        "validation_macro_f1", -1.0
    )
    if (
        best_candidate_name == "LGBMClassifier"
        and extra_trees_score >= 0
        and lightgbm_score - extra_trees_score <= 0.01
    ):
        selected_candidate_name = "ExtraTreesClassifier"
    model = fitted_candidates[selected_candidate_name]
    model_type = type(model).__name__
    x_model_train = np.concatenate((x_train, x_validation))
    y_model_train = np.concatenate((y_train, y_validation))
    model.fit(x_model_train, y_model_train)
    predictions = model.predict(x_test)
    report = classification_report(
        y_test,
        predictions,
        labels=supported_test_classes,
        output_dict=True,
        zero_division=0,
    )
    macro_f1 = float(report["macro avg"]["f1-score"])

    benign_index = [
        i for i, label in enumerate(y_model_train)
        if label in {"benign", "unknown_anomaly"}
    ]
    benign_x = x_model_train[benign_index] if benign_index else x_model_train
    isolation = IsolationForest(
        n_estimators=200,
        contamination=0.01,
        random_state=42,
        n_jobs=-1,
    )
    isolation.fit(benign_x)

    binary_validation_labels = np.where(y_validation == "benign", "benign", "attack")
    binary_test_labels = np.where(y_test == "benign", "benign", "attack")
    target_recall = 0.9
    binary_detector = ExtraTreesClassifier(
        n_estimators=600,
        class_weight="balanced",
        min_samples_leaf=2,
        max_features="sqrt",
        random_state=43,
        n_jobs=-1,
    )
    binary_detector.fit(x_train, np.where(y_train == "benign", "benign", "attack"))
    attack_class_index = list(binary_detector.classes_).index("attack")
    val_probs = binary_detector.predict_proba(x_validation)[:, attack_class_index]
    precision, recall, thresholds = precision_recall_curve(
        binary_validation_labels == "attack",
        val_probs,
    )
    acceptable = np.flatnonzero(recall[:-1] >= target_recall)
    if len(acceptable):
        threshold_index = acceptable[np.argmax(precision[acceptable])]
        binary_threshold = float(thresholds[threshold_index])
    else:
        binary_threshold = 0.5
    binary_validation_predictions = np.where(val_probs >= binary_threshold, "attack", "benign")
    binary_candidate_results = {
        "ExtraTreesClassifier": {
            "validation_target_attack_recall": target_recall,
            "validation_macro_f1": float(
                f1_score(
                    binary_validation_labels,
                    binary_validation_predictions,
                    labels=["benign", "attack"],
                    average="macro",
                    zero_division=0,
                )
            ),
            "validation_accuracy": float(
                accuracy_score(binary_validation_labels, binary_validation_predictions)
            ),
            "validation_threshold": binary_threshold,
        }
    }
    binary_detector.fit(
        x_model_train,
        np.where(y_model_train == "benign", "benign", "attack"),
    )
    attack_class_index = list(binary_detector.classes_).index("attack")
    test_probabilities = binary_detector.predict_proba(x_test)[:, attack_class_index]
    binary_predictions = np.where(test_probabilities >= binary_threshold, "attack", "benign")
    binary_report = classification_report(
        binary_test_labels,
        binary_predictions,
        labels=["benign", "attack"],
        output_dict=True,
        zero_division=0,
    )
    binary_f1 = float(binary_report["macro avg"]["f1-score"])
    binary_accuracy = float(accuracy_score(binary_test_labels, binary_predictions))
    binary_balanced_accuracy = float(
        balanced_accuracy_score(binary_test_labels, binary_predictions)
    )

    # Train the deployed model with all labeled rows after scoring the final file holdout.
    model.fit(x_all, y_all)
    binary_detector.fit(x_all, np.where(y_all == "benign", "benign", "attack"))
    joblib.dump(model, model_dir / "classifier.joblib")
    joblib.dump(binary_detector, model_dir / "binary_detector.joblib")
    joblib.dump(isolation, model_dir / "isolation_forest.joblib")

    metrics = {
        "model_type": model_type,
        "candidate_results": candidate_results,
        "selected_validation_macro_f1": candidate_results[selected_candidate_name]["validation_macro_f1"],
        "model_selection": (
            "highest whole-file validation macro-F1; prefer ExtraTrees when within 0.01 "
            "of LightGBM; final score uses separate whole-file holdout"
        ),
        "dataset": dataset_name,
        "split": split_name,
        "validation_split": real["validation_split"] if real is not None else "random stratified validation",
        "macro_f1": macro_f1,
        "binary_detection": {
            "model_type": "ExtraTreesClassifier",
            "candidate_results": binary_candidate_results,
            "threshold": binary_threshold,
            "macro_f1": binary_f1,
            "accuracy": binary_accuracy,
            "balanced_accuracy": binary_balanced_accuracy,
            "attack_precision": float(binary_report["attack"]["precision"]),
            "attack_recall": float(binary_report["attack"]["recall"]),
            "attack_f1": float(binary_report["attack"]["f1-score"]),
            "class_report": binary_report,
            "confusion_matrix": confusion_matrix(
                binary_test_labels, binary_predictions, labels=["benign", "attack"]
            ).tolist(),
        },
        "samples": int(len(x_all)),
        "classes": classes,
        "feature_names": feature_names,
        "training_data_hash": data_hash,
        "evaluation": "file holdout" if real is not None else "synthetic random split",
        "holdout_samples": int(len(x_test)),
        "classifier_fit_samples_before_final_refit": int(len(x_model_train)),
        "holdout_classes_unseen_in_training": sorted(set(y_test.tolist()) - set(y_train.tolist())),
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=supported_test_classes).tolist(),
        "class_report": report,
        "source_files": real["files"] if real is not None else [],
        "source_row_counts": real["rows_by_file"] if real is not None else {},
        "source_load_errors": real["load_errors"] if real is not None else [],
        "source_rows_processed": sum(real["rows_by_file"].values()) if real is not None else 0,
        "class_counts": {
            str(label): int(np.count_nonzero(y_all == label))
            for label in sorted(set(y_all.tolist()))
        },
    }
    (model_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    (model_dir / "registry.json").write_text(
        json.dumps({
            "version": "1.0",
            "training_data_hash": data_hash,
            "metrics": metrics,
            "feature_list_hash": hashlib.sha256(json.dumps(feature_names).encode()).hexdigest(),
            "model_file": "classifier.joblib",
            "status": "active",
            "created_at": "2026-12-01T00:00:00Z",
        }, indent=2),
        encoding="utf-8",
    )
    return metrics


if __name__ == "__main__":
    result = train()
    print(json.dumps({
        key: result[key]
        for key in (
            "dataset", "split", "samples", "holdout_samples", "classes",
            "feature_names", "macro_f1", "binary_detection", "training_data_hash",
        )
    }, indent=2))
