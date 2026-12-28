"""Input validation tests for model evaluation metrics."""

import numpy as np
import pytest

from models.evaluation.metrics import compute_metrics


def test_metrics_reject_empty_evaluation_data():
    with pytest.raises(ValueError, match="empty dataset"):
        compute_metrics([], [])


def test_metrics_reject_mismatched_prediction_lengths():
    with pytest.raises(ValueError, match="equal lengths"):
        compute_metrics([0, 1], [1])


def test_metrics_reject_non_binary_labels():
    with pytest.raises(ValueError, match="binary labels"):
        compute_metrics([0, 2], [0, 1])


def test_metrics_reject_non_finite_scores():
    with pytest.raises(ValueError, match="finite values"):
        compute_metrics([0, 1], [0, 1], [0.1, np.nan])


def test_metrics_accept_valid_binary_inputs():
    result = compute_metrics([0, 1, 0, 1], [0, 1, 1, 1], [0.1, 0.9, 0.7, 0.8])
    assert result["support"] == 4
    assert result["fp"] == 1
    assert result["tp"] == 2
    assert result["pr_auc"] > 0.0
