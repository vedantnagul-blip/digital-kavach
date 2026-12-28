"""Shared evaluation helpers. All numbers come from executed predictions."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

# Avoid matplotlib trying to create a cache under a non-directory ~/.config path.
os.environ.setdefault("MPLCONFIGDIR", str(Path(tempfile.gettempdir()) / "digital_kavach_mpl"))
from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def compute_metrics(y_true: Any, y_pred: Any, y_score: Any | None = None) -> dict[str, Any]:
    """Compute binary metrics after validating shapes, labels and score values."""
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    if y_true.ndim != 1 or y_pred.ndim != 1:
        raise ValueError("y_true and y_pred must be one-dimensional")
    if len(y_true) == 0:
        raise ValueError("cannot evaluate an empty dataset")
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have equal lengths")
    if not set(np.unique(y_true)).issubset({0, 1}):
        raise ValueError("y_true must contain only binary labels 0 and 1")
    if not set(np.unique(y_pred)).issubset({0, 1}):
        raise ValueError("y_pred must contain only binary labels 0 and 1")
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(x) for x in cm.ravel())
    denom_neg, denom_pos = tn + fp, tp + fn
    metrics = {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(fp / denom_neg, 4) if denom_neg else 0.0,
        "false_negative_rate": round(fn / denom_pos, 4) if denom_pos else 0.0,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "support": int(len(y_true)),
        "confusion_matrix": cm.tolist(),
    }
    if y_score is not None:
        scores = np.asarray(y_score, dtype=float)
        if scores.ndim != 1 or len(scores) != len(y_true):
            raise ValueError("y_score length must match y_true length and be one-dimensional")
        if not np.isfinite(scores).all():
            raise ValueError("y_score must contain only finite values")
        metrics["pr_auc"] = round(float(average_precision_score(y_true, scores)), 4)
    return metrics


def plot_confusion_matrix(cm: list[list[int]], path: Path, title: str) -> str:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(4.2, 3.4))
    arr = np.array(cm)
    ax.imshow(arr, cmap="Blues")
    ax.set_title(title, fontsize=10)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_xticks([0, 1], ["legit/safe", "phish/scam"])
    ax.set_yticks([0, 1], ["legit/safe", "phish/scam"])
    for (i, j), v in np.ndenumerate(arr):
        ax.text(
            j,
            i,
            str(v),
            ha="center",
            va="center",
            color="white" if v > arr.max() / 2 else "black",
            fontsize=11,
        )
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=120)
    plt.close(fig)
    return str(path)
