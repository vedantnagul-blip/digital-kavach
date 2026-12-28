"""Regression tests for positive-class score selection in URL evaluation."""

import numpy as np
import pytest

from models.training.train_all import _positive_scores


class ReversedClassOrderEstimator:
    # Probability columns follow this order: class 1, then class 0.
    classes_ = np.array([1, 0])

    def predict_proba(self, values):
        return np.array([[0.91, 0.09], [0.20, 0.80]], dtype=float)


class MissingPositiveClassEstimator:
    classes_ = np.array([0, 2])

    def predict_proba(self, values):
        return np.array([[0.4, 0.6]], dtype=float)


def test_positive_scores_select_internal_label_one_not_second_column():
    scores = _positive_scores(ReversedClassOrderEstimator(), np.zeros((2, 1)))

    assert scores.tolist() == pytest.approx([0.91, 0.20])


def test_positive_scores_reject_classifier_without_internal_positive_label():
    with pytest.raises(ValueError, match="positive class label 1"):
        _positive_scores(MissingPositiveClassEstimator(), np.zeros((1, 1)))


class ReversedDecisionEstimator:
    # Binary margins point toward classes_[1], which is legitimate label 0.
    classes_ = np.array([1, 0])

    def decision_function(self, values):
        return np.array([-2.0, 2.0])


def test_decision_scores_are_oriented_toward_internal_phishing_label_one():
    scores = _positive_scores(ReversedDecisionEstimator(), np.zeros((2, 1)))

    assert scores.tolist() == pytest.approx([2.0, -2.0])


def test_url_candidate_selection_rejects_empty_candidate_set():
    from models.training.train_all import _select_url_candidate

    with pytest.raises(ValueError, match="empty candidate list"):
        _select_url_candidate([])
