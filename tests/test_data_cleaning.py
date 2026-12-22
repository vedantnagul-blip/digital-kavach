"""Dataset cleaning label compatibility tests."""
import pandas as pd
import pytest

from scripts.clean_data import _with_binary_labels


@pytest.mark.parametrize(
    ("column", "values", "expected"),
    [
        ("label", ["scam", "safe"], [1, 0]),
        ("label_class", ["phishing", "legitimate"], [1, 0]),
        ("label", [1, 0], [1, 0]),
        ("label_bin", [1, 0], [1, 0]),
    ],
)
def test_synthetic_label_formats_map_to_internal_binary_labels(column, values, expected):
    result = _with_binary_labels(pd.DataFrame({"text": ["a", "b"], column: values}), "test")

    assert result["label_bin"].tolist() == expected


def test_unknown_synthetic_label_is_rejected_instead_of_becoming_safe():
    frame = pd.DataFrame({"text": ["example"], "label_class": ["uncertain"]})

    with pytest.raises(ValueError, match="Unsupported message label"):
        _with_binary_labels(frame, "test")
