"""Regression tests for external URL evaluation label semantics."""

import numpy as np
import pytest

from models.training.train_all import _phishing_flag_rate


def test_phishing_flag_rate_uses_internal_positive_label_one():
    assert _phishing_flag_rate(np.array([1, 0, 1, 1])) == pytest.approx(0.75)


def test_phishing_flag_rate_zero_when_no_phishing_predictions():
    assert _phishing_flag_rate(np.array([0, 0, 0])) == 0.0


def test_phishing_flag_rate_rejects_empty_predictions():
    with pytest.raises(ValueError, match="empty prediction set"):
        _phishing_flag_rate(np.array([], dtype=int))
