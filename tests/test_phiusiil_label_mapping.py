"""Source-to-internal label conversion regression tests."""

import pytest

from scripts.clean_data import _phiusiil_internal_label


@pytest.mark.parametrize(("source_label", "internal_label"), [(0, 1), (1, 0), ("0", 1), ("1", 0)])
def test_phiusiil_source_labels_are_converted_to_internal_semantics(source_label, internal_label):
    assert _phiusiil_internal_label(source_label) == internal_label


@pytest.mark.parametrize("invalid_label", [2, -1, 0.5, "phishing", None])
def test_phiusiil_rejects_unknown_source_labels(invalid_label):
    with pytest.raises(ValueError, match="expected source label 0 or 1"):
        _phiusiil_internal_label(invalid_label)
