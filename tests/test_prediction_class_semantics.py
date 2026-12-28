"""Regression tests for safe positive-class inference semantics."""

import numpy as np
import pytest

from models.prediction import predict_proba, predict_proba_features


class ReversedProbabilityEstimator:
    classes_ = np.array([1, 0])

    def predict_proba(self, values):
        return np.array([[0.93, 0.07], [0.12, 0.88]], dtype=float)


class MissingPositiveProbabilityEstimator:
    classes_ = np.array([0, 2])

    def predict_proba(self, values):
        return np.array([[0.1, 0.9]] * len(values), dtype=float)


class ReversedMarginEstimator:
    # sklearn binary decision_function is positive toward classes_[1].
    classes_ = np.array([1, 0])

    def decision_function(self, values):
        return np.array([-2.0, 2.0])


def test_text_inference_uses_explicit_positive_label():
    result = predict_proba(ReversedProbabilityEstimator(), ["a", "b"])
    assert result == pytest.approx([0.93, 0.12])


def test_feature_inference_uses_explicit_positive_label():
    result = predict_proba_features(ReversedProbabilityEstimator(), np.zeros((2, 1)))
    assert result == pytest.approx([0.93, 0.12])


def test_missing_positive_class_fails_closed_to_zero_score():
    result = predict_proba(MissingPositiveProbabilityEstimator(), ["a"])
    assert result == [0.0]


def test_binary_decision_margin_is_oriented_toward_label_one():
    result = predict_proba(ReversedMarginEstimator(), ["a", "b"])
    assert result[0] > 0.8
    assert result[1] < 0.2
