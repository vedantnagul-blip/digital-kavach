"""Model loading for offline inference. A missing model is not an error:
the rule/knowledge-base engines still work fully offline."""
from __future__ import annotations
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

import joblib

from config.settings import MODELS
from config.logging_config import get_logger

log = get_logger("models.prediction")
_MODEL_NAME = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def _model_file(name: str, suffix: str) -> Path:
    """Resolve only simple model identifiers beneath the trusted model directory."""
    if not isinstance(name, str) or not _MODEL_NAME.fullmatch(name):
        raise ValueError("Invalid model name")
    root = MODELS.resolve()
    path = (MODELS / f"{name}{suffix}").resolve()
    if path.parent != root:
        raise ValueError("Model path escapes the trusted model directory")
    return path

def _sigmoid(value: float) -> float:
    """Numerically stable sigmoid for uncalibrated decision-function margins."""
    if value >= 0:
        z = math.exp(-value)
        return 1.0 / (1.0 + z)
    z = math.exp(value)
    return z / (1.0 + z)




def available_models() -> list[str]:
    return sorted(p.stem for p in MODELS.glob("*.joblib"))


def load_model(name: str) -> Any | None:
    path = _model_file(name, ".joblib")
    if not path.exists():
        return None
    try:
        return joblib.load(path)
    except Exception as exc:                                  # noqa: BLE001
        log.warning("could not load %s: %s", name, exc)
        return None


def load_metadata(name: str) -> dict[str, Any]:
    path = _model_file(name, ".metadata.json")
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def load_score_calibrator(name: str) -> dict[str, float] | None:
    """Load a score calibrator only when it matches the current model hash."""
    calibration_path = _model_file(name, ".calibration.json")
    model_path = _model_file(name, ".joblib")
    if not calibration_path.is_file() or not model_path.is_file():
        return None
    try:
        document = json.loads(calibration_path.read_text(encoding="utf-8"))
        digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
        intercept = float(document["intercept"])
        coefficient = float(document["coefficient"])
        if (document.get("schema_version") != 1
                or document.get("model_sha256") != digest
                or not math.isfinite(intercept) or not math.isfinite(coefficient)):
            return None
        return {"intercept": intercept, "coefficient": coefficient}
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        return None


def _apply_score_calibrator(scores: list[float], calibrator: dict[str, float] | None) -> list[float]:
    if calibrator is None:
        return scores
    return [_sigmoid(calibrator["intercept"] + calibrator["coefficient"] * float(score))
            for score in scores]


def predict_proba(model: Any, values: list[str],
                  calibrator: dict[str, float] | None = None) -> list[float]:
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
            return _apply_score_calibrator([float(p[pos]) for p in model.predict_proba(values)], calibrator)
        if hasattr(model, "decision_function"):
            return _apply_score_calibrator([_sigmoid(float(v)) for v in model.decision_function(values)], calibrator)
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
