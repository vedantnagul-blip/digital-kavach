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
import numpy as np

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
        metadata = load_metadata(name)
        expected_hash = metadata.get("training_provenance", {}).get("model_sha256")
        if expected_hash:
            actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                log.warning("model %s failed its metadata SHA-256 integrity check", name)
                return None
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


def _positive_class_index(model: Any, probability_columns: int) -> int:
    """Find the probability column for internal positive label 1."""
    classes = getattr(model, "classes_", None)
    if classes is None:
        raise ValueError("Classifier does not expose classes_; cannot identify positive label 1")
    labels = list(classes)
    if 1 not in labels:
        raise ValueError("Classifier does not contain internal positive class label 1")
    index = labels.index(1)
    if len(labels) != probability_columns or index >= probability_columns:
        raise ValueError("Classifier probability columns do not match classes_")
    return index


def _positive_decision_scores(model: Any, values: Any) -> list[float]:
    """Orient binary decision margins toward internal positive class label 1."""
    margins = np.asarray(model.decision_function(values), dtype=float)
    classes = list(getattr(model, "classes_", []))
    if 1 not in classes:
        raise ValueError("Decision model must expose classes_ containing label 1")
    if margins.ndim == 1 and len(classes) == 2:
        if classes.index(1) == 0:
            margins = -margins
        return [_sigmoid(float(value)) for value in margins]
    if margins.ndim == 2 and margins.shape[1] == len(classes):
        return [_sigmoid(float(value)) for value in margins[:, classes.index(1)]]
    raise ValueError("Decision-function output shape does not match classes_")


def predict_proba(model: Any, values: list[str],
                  calibrator: dict[str, float] | None = None) -> list[float]:
    """Return a positive-class score; uncalibrated margins are not probabilities."""
    if model is None or not values:
        return [0.0] * len(values)
    try:
        if hasattr(model, "predict_proba"):
            probabilities = np.asarray(model.predict_proba(values), dtype=float)
            if probabilities.ndim != 2 or probabilities.shape[0] != len(values):
                raise ValueError("Classifier returned an invalid probability matrix")
            index = _positive_class_index(model, probabilities.shape[1])
            scores = [float(row[index]) for row in probabilities]
            if any(not math.isfinite(score) or score < 0.0 or score > 1.0 for score in scores):
                raise ValueError("Classifier returned invalid probabilities")
            return _apply_score_calibrator(scores, calibrator)
        if hasattr(model, "decision_function"):
            return _apply_score_calibrator(_positive_decision_scores(model, values), calibrator)
    except Exception as exc:                                  # noqa: BLE001
        log.warning("prediction failed: %s", exc)
    return [0.0] * len(values)


def predict_proba_features(model: Any, X: Any) -> list[float]:
    """Return positive-class scores for a tabular feature matrix."""
    if model is None:
        return [0.0] * len(X)
    try:
        if hasattr(model, "predict_proba"):
            probabilities = np.asarray(model.predict_proba(X), dtype=float)
            if probabilities.ndim != 2 or probabilities.shape[0] != len(X):
                raise ValueError("Classifier returned an invalid probability matrix")
            index = _positive_class_index(model, probabilities.shape[1])
            scores = [float(row[index]) for row in probabilities]
            if any(not math.isfinite(score) or score < 0.0 or score > 1.0 for score in scores):
                raise ValueError("Classifier returned invalid probabilities")
            return scores
        if hasattr(model, "decision_function"):
            return _positive_decision_scores(model, X)
    except Exception as exc:                                  # noqa: BLE001
        log.warning("tabular prediction failed: %s", exc)
    return [0.0] * len(X)
