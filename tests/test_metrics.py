"""Metric tests for score-aware model evaluation."""

import numpy as np
import pytest
from sklearn.metrics import average_precision_score

from models.evaluation.metrics import compute_metrics


def test_compute_metrics_reports_pr_auc_from_continuous_scores():
    y_true = np.asarray([0, 0, 1, 1])
    y_pred = np.asarray([0, 1, 0, 1])
    y_score = np.asarray([0.1, 0.8, 0.4, 0.9])

    result = compute_metrics(y_true, y_pred, y_score=y_score)

    assert result["pr_auc"] == round(float(average_precision_score(y_true, y_score)), 4)
    assert 0.0 <= result["pr_auc"] <= 1.0


def test_compute_metrics_keeps_pr_auc_optional_for_rule_only_predictions():
    result = compute_metrics([0, 1], [0, 1])

    assert "pr_auc" not in result


def test_compute_metrics_rejects_score_length_mismatch():
    with pytest.raises(ValueError, match="y_score length"):
        compute_metrics([0, 1], [0, 1], y_score=[0.1])
