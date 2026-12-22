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



def test_synthetic_holdout_removes_shared_template_families_and_exact_text():
    from scripts.clean_data import _remove_holdout_overlap

    train = pd.DataFrame([
        {"text": "Training variant one", "template_id": "family_a"},
        {"text": "Training exact duplicate", "template_id": "family_b"},
    ])
    holdout = pd.DataFrame([
        {"text": "Different wording from same family", "template_id": "family_a"},
        {"text": "Training exact duplicate", "template_id": "family_c"},
        {"text": "Independent holdout example", "template_id": "family_d"},
    ])

    remaining, stats = _remove_holdout_overlap(train, holdout)

    assert remaining["text"].tolist() == ["Independent holdout example"]
    assert stats["overlapping_template_families_removed"] == 1
    assert stats["holdout_template_rows_removed"] == 1
    assert stats["holdout_exact_text_rows_removed"] == 1



def test_blank_template_ids_fall_back_to_exact_text_overlap():
    from scripts.clean_data import _remove_holdout_overlap

    train = pd.DataFrame([{"text": "Training message", "template_id": ""}])
    holdout = pd.DataFrame([
        {"text": "Training message", "template_id": ""},
        {"text": "Independent wording", "template_id": ""},
    ])

    remaining, stats = _remove_holdout_overlap(train, holdout)

    assert remaining["text"].tolist() == ["Independent wording"]
    assert stats["overlapping_template_families_removed"] == 0
    assert stats["holdout_exact_text_rows_removed"] == 1
