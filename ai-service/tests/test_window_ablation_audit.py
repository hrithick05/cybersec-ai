import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from detector.model_input import model_input_for_estimator

from scripts.validate_window_ablation import _attack_auc_scorer


class _AttackProbabilityModel:
    classes_ = np.asarray(["attack", "benign"])

    def predict_proba(self, values):
        attack_probability = np.asarray(values)[:, 0]
        return np.column_stack((attack_probability, 1.0 - attack_probability))


def test_permutation_scorer_uses_attack_class_not_last_class():
    values = np.asarray([[0.01], [0.1], [0.8], [0.99]])
    truth = np.asarray([0, 0, 1, 1])

    assert _attack_auc_scorer(
        _AttackProbabilityModel(), values, truth
    ) == 1.0


def test_lightgbm_prediction_input_keeps_training_feature_names():
    model = LGBMClassifier(
        n_estimators=3,
        min_child_samples=1,
        n_jobs=1,
        num_threads=1,
        verbosity=-1,
    )
    training = pd.DataFrame(
        {"flow_duration": [0.0, 0.1, 0.9, 1.0], "packet_count": [1, 2, 8, 9]}
    )
    model.fit(training, ["benign", "benign", "attack", "attack"])
    values = np.asarray([[0.95, 8.5]])
    model_input = model_input_for_estimator(
        model, values, ["flow_duration", "packet_count"]
    )

    assert isinstance(model_input, pd.DataFrame)
    assert list(model_input.columns) == list(training.columns)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        model.predict_proba(model_input)
    assert not any(
        "does not have valid feature names" in str(item.message)
        for item in caught
    )
