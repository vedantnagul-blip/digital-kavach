#!/usr/bin/env python3
"""Fit and evaluate a Platt score calibrator using an audited public validation CSV.

The calibration split fits the mapping. The untouched test split evaluates it.
Promotion is opt-in and requires lower Brier score AND expected calibration error
on the untouched test split. The underlying classifier is never retrained here.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, confusion_matrix, log_loss

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import DATA_REPORTS, MODELS  # noqa: E402
from datasets.downloaders import utcnow  # noqa: E402
from models.prediction import load_model, predict_proba  # noqa: E402
from scripts.audit_message_validation import audit_file  # noqa: E402


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ece(y_true: np.ndarray, scores: np.ndarray, bins: int = 10) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    value = 0.0
    for index in range(bins):
        mask = ((scores >= edges[index]) &
                (scores <= edges[index + 1] if index == bins - 1 else scores < edges[index + 1]))
        if mask.any():
            value += float(mask.sum() / len(y_true)) * abs(
                float(scores[mask].mean()) - float(y_true[mask].mean())
            )
    return float(value)


def _threshold_metrics(y: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = (int(x) for x in confusion_matrix(y, pred, labels=[0, 1]).ravel())
    return {
        "threshold": threshold, "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "false_negative_rate": fn / (fn + tp) if fn + tp else 0.0,
    }


def _load_rows(path: Path) -> dict[str, list[dict]]:
    partitions = {"calibration": [], "test": []}
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            partitions[row["split"].strip().casefold()].append(row)
    return partitions


def evaluate(path: Path, promote: bool = False) -> dict:
    audit = audit_file(path)
    if audit["status"] != "candidate_for_manual_signoff":
        raise ValueError("Validation CSV failed audit; inspect its redacted audit report.")
    model_path = MODELS / "message_model.joblib"
    model = load_model("message_model")
    if model is None or not model_path.is_file():
        raise FileNotFoundError("A trusted message_model.joblib is required.")
    partitions = _load_rows(path)

    def scores_for(rows: list[dict]) -> tuple[np.ndarray, np.ndarray, Counter]:
        texts = [row["text"] for row in rows]
        labels = np.asarray([1 if row["label"].strip().casefold() == "scam" else 0 for row in rows], dtype=int)
        scores = np.asarray(predict_proba(model, texts), dtype=float)
        if not np.isfinite(scores).all() or ((scores < 0) | (scores > 1)).any():
            raise ValueError("Model returned invalid scores; calibration aborted.")
        languages = Counter(row["language"].strip().casefold() for row in rows)
        return labels, scores, languages

    y_cal, raw_cal, cal_languages = scores_for(partitions["calibration"])
    y_test, raw_test, test_languages = scores_for(partitions["test"])
    if len(set(y_cal)) != 2 or len(set(y_test)) != 2:
        raise ValueError("Both calibration and untouched test partitions must contain both labels.")

    calibrator = LogisticRegression(solver="lbfgs", max_iter=1000, random_state=42)
    calibrator.fit(raw_cal.reshape(-1, 1), y_cal)
    calibrated_test = calibrator.predict_proba(raw_test.reshape(-1, 1))[:, 1]

    raw_brier = float(brier_score_loss(y_test, raw_test))
    calibrated_brier = float(brier_score_loss(y_test, calibrated_test))
    raw_ece = _ece(y_test, raw_test)
    calibrated_ece = _ece(y_test, calibrated_test)
    document = {
        "schema_version": 1,
        "method": "platt_logistic_on_existing_message_model_score",
        "intercept": float(calibrator.intercept_[0]),
        "coefficient": float(calibrator.coef_[0][0]),
        "model_sha256": _sha256(model_path),
        "dataset_sha256": _sha256(path),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "calibration_rows": len(y_cal),
        "test_rows": len(y_test),
        "scikit_learn_version": sklearn.__version__,
        "note": "Fit on calibration split; evaluated on untouched test split. Not a fraud guarantee.",
    }
    report = {
        "status": "evaluated_not_promoted",
        "evaluated_at": utcnow(),
        "calibration_language_counts": dict(cal_languages),
        "test_language_counts": dict(test_languages),
        "raw_test": {
            "brier_score": raw_brier, "expected_calibration_error_10_bins": raw_ece,
            "log_loss": float(log_loss(y_test, raw_test, labels=[0, 1])),
            "thresholds": [_threshold_metrics(y_test, raw_test, t) for t in (0.5, 0.7, 0.8, 0.9)],
        },
        "calibrated_test": {
            "brier_score": calibrated_brier,
            "expected_calibration_error_10_bins": calibrated_ece,
            "log_loss": float(log_loss(y_test, calibrated_test, labels=[0, 1])),
            "thresholds": [_threshold_metrics(y_test, calibrated_test, t) for t in (0.5, 0.7, 0.8, 0.9)],
        },
        "promotion_guard": {
            "brier_improved": calibrated_brier < raw_brier,
            "ece_improved": calibrated_ece < raw_ece,
            "promote_requested": promote,
        },
        "calibrator": document,
        "limitations": (
            "A passing file audit and calibration score do not prove dataset representativeness, "
            "independent source families, or production accuracy. Human/legal/source sign-off is still required."
        ),
    }
    report_path = DATA_REPORTS / "message_calibration_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    candidate_path = DATA_REPORTS / "message_model.calibration.candidate.json"
    candidate_path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if promote:
        if not (calibrated_brier < raw_brier and calibrated_ece < raw_ece):
            raise ValueError("Promotion refused: calibration did not improve both Brier score and ECE on untouched test data.")
        active_path = MODELS / "message_model.calibration.json"
        active_path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        report["status"] = "promoted"
        report["active_calibrator"] = str(active_path.relative_to(ROOT))
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path, help="Audited human-reviewed public-source CSV")
    parser.add_argument("--promote", action="store_true",
                        help="Promote only if Brier score and ECE both improve on untouched test data.")
    args = parser.parse_args()
    try:
        report = evaluate(args.csv_path, promote=args.promote)
    except (OSError, ValueError, KeyError, csv.Error) as exc:
        print(f"Calibration blocked: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
