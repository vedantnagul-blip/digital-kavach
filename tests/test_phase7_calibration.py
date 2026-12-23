from __future__ import annotations

import hashlib
import json

from models.prediction import load_score_calibrator, predict_proba, _apply_score_calibrator


class ProbabilityModel:
    classes_ = [0, 1]
    def predict_proba(self, values):
        return [[0.8, 0.2] for _ in values]


def test_score_calibrator_maps_scores():
    result = _apply_score_calibrator([0.2, 0.8], {"intercept": -2.0, "coefficient": 5.0})
    assert 0 < result[0] < result[1] < 1


def test_predict_proba_supports_optional_calibrator():
    raw = predict_proba(ProbabilityModel(), ["one"])
    calibrated = predict_proba(ProbabilityModel(), ["one"],
                               calibrator={"intercept": 0.0, "coefficient": 2.0})
    assert raw == [0.2]
    assert calibrated[0] > raw[0]


def test_calibrator_rejected_when_model_hash_changes(tmp_path, monkeypatch):
    import models.prediction as prediction
    models_dir = tmp_path / "models"
    models_dir.mkdir()
    artifact = models_dir / "message_model.joblib"
    artifact.write_bytes(b"trusted test artifact")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    calibration_path = models_dir / "message_model.calibration.json"
    calibration_path.write_text(json.dumps({
        "schema_version": 1, "intercept": 0.0, "coefficient": 1.0,
        "model_sha256": "wrong-hash"
    }), encoding="utf-8")
    monkeypatch.setattr(prediction, "MODELS", models_dir)
    assert load_score_calibrator("message_model") is None
    calibration_path.write_text(json.dumps({
        "schema_version": 1, "intercept": 0.0, "coefficient": 1.0,
        "model_sha256": digest
    }), encoding="utf-8")
    assert load_score_calibrator("message_model") == {"intercept": 0.0, "coefficient": 1.0}
