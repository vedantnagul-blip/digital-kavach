"""Numerical safety tests for offline model inference."""

from __future__ import annotations

from models.prediction import predict_proba, predict_proba_features


class ExtremeMarginEstimator:
    # sklearn binary margins are oriented toward classes_[1].
    classes_ = [0, 1]

    def decision_function(self, values):
        return [-1000.0, 0.0, 1000.0]


def test_text_model_decision_margins_do_not_overflow():
    scores = predict_proba(ExtremeMarginEstimator(), ["negative", "neutral", "positive"])

    assert scores[0] == 0.0
    assert scores[1] == 0.5
    assert scores[2] == 1.0


def test_feature_model_decision_margins_do_not_overflow():
    scores = predict_proba_features(ExtremeMarginEstimator(), [[0.0], [1.0], [2.0]])

    assert scores[0] == 0.0
    assert scores[1] == 0.5
    assert scores[2] == 1.0
