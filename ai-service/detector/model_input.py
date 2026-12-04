from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier


def model_input_for_estimator(
    model: Any,
    values: np.ndarray,
    feature_names: list[str] | None = None,
) -> np.ndarray | pd.DataFrame:
    array = np.asarray(values)
    if not isinstance(model, LGBMClassifier):
        return array
    names = feature_names or list(getattr(model, "feature_names_in_", []))
    if len(names) != array.shape[1]:
        raise ValueError(
            "LightGBM feature names must match the input matrix width"
        )
    return pd.DataFrame(array, columns=names)
