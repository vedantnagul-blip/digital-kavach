"""Model loading for offline inference. A missing model is not an error:
the rule/knowledge-base engines still work fully offline."""
from __future__ import annotations
import json
import math
from pathlib import Path
from typing import Any

import joblib

from config.settings import MODELS
from config.logging_config import get_logger

log = get_logger("models.prediction")
\ndef _sigmoid(value: float) -> float:\n    \"\"\"Numerically stable sigmoid for uncalibrated decision-function margins.\"\"\"\n    if value >= 0:\n        z = math.exp(-value)\n        return 1.0 / (1.0 + z)\n    z = math.exp(value)\n    return z / (1.0 + z)\n\n\n

def available_models() -> list[str]:
    return sorted(p.stem for p in MODELS.glob("*.joblib"))


def load_model(name: str) -> Any | None:
    path = MODELS / f"{name}.joblib"
    if not path.exists():
        return None
    try:
        return joblib.load(path)
    except Exception as exc:                                  # noqa: BLE001
        log.warning("could not load %s: %s", name, exc)
        return None


def load_metadata(name: str) -> dict[str, Any]:
    path = MODELS / f"{name}.metadata.json"
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def predict_proba(model: Any, values: list[str]) -> list[float]:
    """Return P(positive class) when the estimator supports probabilities.

    LinearSVC exposes decision_function instead: we return a *sigmoid-mapped
    margin* and mark it as a score, not a calibrated probability.
    """
    if model is None or not values:
        return [0.0] * len(values)
    try:
        if hasattr(model, "predict_proba"):
            classes = list(model.classes_)
            pos = classes.index(1) if 1 in classes else len(classes) - 1
            return [float(p[pos]) for p in model.predict_proba(values)]
        if hasattr(model, "decision_function"):
            return [_sigmoid(float(v)) for v in model.decision_function(values)]
    except Exception as exc:                                  # noqa: BLE001
        log.warning("prediction failed: %s", exc)
    return [0.0] * len(values)


def predict_proba_features(model: Any, X: Any) -> list[float]:
    """P(positive class) for a tabular feature matrix."""
    if model is None:
        return [0.0] * len(X)
    try:
        if hasattr(model, "predict_proba"):
            classes = list(model.classes_)
            pos = classes.index(1) if 1 in classes else len(classes) - 1
            return [float(row[pos]) for row in model.predict_proba(X)]
        if hasattr(model, "decision_function"):
            return [_sigmoid(float(v)) for v in model.decision_function(X)]
    except Exception as exc:                                  # noqa: BLE001
        log.warning("tabular prediction failed: %s", exc)
    return [0.0] * len(X)
