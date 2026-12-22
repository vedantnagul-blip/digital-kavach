"""Leakage-control tests for message-model training splits."""
import numpy as np
import pandas as pd

from models.training.train_all import (
    _grouped_message_splits,
    _grouped_url_splits,
    _message_group_keys,
    _select_message_candidate,
    _filter_message_holdout_overlap,
    _url_feature_matrix,
)


def test_synthetic_message_variants_are_grouped_by_template_id():
    frame = pd.DataFrame([
        {"text": "KYC link scam one", "origin": "synthetic", "language": "hi",
         "category": "bank_scam", "source": "generated", "template_id": "bank_01"},
        {"text": "KYC link scam two", "origin": "synthetic", "language": "mr",
         "category": "other", "source": "generated", "template_id": "bank_01"},
        {"text": "KYC link scam three", "origin": "synthetic", "language": "hi",
         "category": "bank_scam", "source": "generated", "template_id": "bank_02"},
        {"text": "Unique real SMS", "origin": "real", "language": "en", "category": "unknown"},
    ])
    groups = _message_group_keys(frame)

    assert groups[0] == groups[1]
    assert groups[0] != groups[2]
    assert groups[3].startswith("real:")


def test_synthetic_rows_without_template_id_group_by_pattern_id():
    frame = pd.DataFrame([
        {"text": "KYC link scam English", "origin": "synthetic", "source": "generated",
         "pattern_id": "IN-KYC-001"},
        {"text": "केवाईसी लिंक स्कैम हिंदी", "origin": "synthetic", "source": "generated",
         "pattern_id": "IN-KYC-001"},
        {"text": "UPI collect request scam", "origin": "synthetic", "source": "generated",
         "pattern_id": "IN-UPI-001"},
        {"text": "Unique legitimate message", "origin": "synthetic", "source": "generated",
         "pattern_id": ""},
    ])
    groups = _message_group_keys(frame)

    assert groups[0] == groups[1]
    assert groups[0] != groups[2]
    assert groups[2] != groups[3]


def test_synthetic_rows_without_template_id_use_normalized_text_fallback():
    frame = pd.DataFrame([
        {"text": "  KYC LINK scam  ", "origin": "synthetic", "source": "legacy"},
        {"text": "kyc link scam", "origin": "synthetic", "source": "legacy"},
        {"text": "different template wording", "origin": "synthetic", "source": "legacy"},
    ])
    groups = _message_group_keys(frame)

    assert groups[0] == groups[1]
    assert groups[0] != groups[2]


def test_grouped_message_split_has_no_group_leakage():
    rows = []
    labels = []
    for label, prefix in ((0, "legit"), (1, "scam")):
        for i in range(20):
            for variant in range(2):
                rows.append({
                    "text": f"{prefix} example category {i} variant {variant}",
                    "origin": "synthetic",
                    "language": "en",
                    "category": f"{prefix}_{i}",
                    "template_id": f"{prefix}_{i}",
                    "source": "generated",
                })
                labels.append(label)
    frame = pd.DataFrame(rows)
    y = np.asarray(labels, dtype=int)
    groups = _message_group_keys(frame)
    train, validation, test = _grouped_message_splits(y, groups)

    assert set(groups[train]).isdisjoint(set(groups[validation]))
    assert set(groups[train]).isdisjoint(set(groups[test]))
    assert set(groups[validation]).isdisjoint(set(groups[test]))
    assert set(y[train]) == {0, 1}
    assert set(y[validation]) == {0, 1}
    assert set(y[test]) == {0, 1}



def test_grouped_url_split_keeps_domains_disjoint_and_labels_present():
    labels = []
    groups = []
    for label, prefix in ((0, "legit"), (1, "phish")):
        for i in range(30):
            for variant in range(2):
                labels.append(label)
                groups.append(f"{prefix}-domain-{i}")
    y = np.asarray(labels, dtype=int)
    group_array = np.asarray(groups, dtype=object)

    train, validation, test = _grouped_url_splits(y, group_array)

    assert set(group_array[train]).isdisjoint(set(group_array[validation]))
    assert set(group_array[train]).isdisjoint(set(group_array[test]))
    assert set(group_array[validation]).isdisjoint(set(group_array[test]))
    assert set(y[train]) == {0, 1}
    assert set(y[validation]) == {0, 1}
    assert set(y[test]) == {0, 1}



def test_message_model_selection_prefers_f1_within_validation_fpr_guardrail():
    candidates = [
        {"model": "low_fpr_low_f1", "validation_false_positive_rate": 0.001,
         "validation_f1": 0.30, "validation_false_negative_rate": 0.70},
        {"model": "balanced", "validation_false_positive_rate": 0.02,
         "validation_f1": 0.90, "validation_false_negative_rate": 0.10},
        {"model": "high_fpr", "validation_false_positive_rate": 0.08,
         "validation_f1": 0.98, "validation_false_negative_rate": 0.02},
    ]

    assert _select_message_candidate(candidates)["model"] == "balanced"


def test_message_model_selection_falls_back_when_no_candidate_meets_fpr_guardrail():
    candidates = [
        {"model": "lower_f1", "validation_false_positive_rate": 0.08,
         "validation_f1": 0.70, "validation_false_negative_rate": 0.30},
        {"model": "higher_f1", "validation_false_positive_rate": 0.12,
         "validation_f1": 0.85, "validation_false_negative_rate": 0.15},
    ]

    assert _select_message_candidate(candidates)["model"] == "higher_f1"


def test_url_feature_cache_rebuilds_when_url_input_changes(tmp_path, monkeypatch):
    import models.training.train_all as training

    monkeypatch.setattr(
        training,
        "extract_url_features",
        lambda url: {name: float(sum(ord(char) for char in url)) for name in training.ML_FEATURES},
    )
    cache = tmp_path / "url_features.npz"

    first = _url_feature_matrix(["https://first.example/"], cache)
    second = _url_feature_matrix(["https://other.example/"], cache)

    assert first.shape == second.shape == (1, len(training.ML_FEATURES))
    assert not np.array_equal(first, second)

    frame = pd.DataFrame([
        {"text": "  KYC LINK scam  ", "origin": "synthetic", "source": "legacy"},
        {"text": "kyc link scam", "origin": "synthetic", "source": "legacy"},
        {"text": "different template wording", "origin": "synthetic", "source": "legacy"},
    ])
    groups = _message_group_keys(frame)

    assert groups[0] == groups[1]
    assert groups[0] != groups[2]


def test_grouped_message_split_has_no_group_leakage():
    rows = []
    labels = []
    for label, prefix in ((0, "legit"), (1, "scam")):
        for i in range(20):
            for variant in range(2):
                rows.append({
                    "text": f"{prefix} example category {i} variant {variant}",
                    "origin": "synthetic",
                    "language": "en",
                    "category": f"{prefix}_{i}",
                    "template_id": f"{prefix}_{i}",
                    "source": "generated",
                })
                labels.append(label)
    frame = pd.DataFrame(rows)
    y = np.asarray(labels, dtype=int)
    groups = _message_group_keys(frame)
    train, validation, test = _grouped_message_splits(y, groups)

    assert set(groups[train]).isdisjoint(set(groups[validation]))
    assert set(groups[train]).isdisjoint(set(groups[test]))
    assert set(groups[validation]).isdisjoint(set(groups[test]))
    assert set(y[train]) == {0, 1}
    assert set(y[validation]) == {0, 1}
    assert set(y[test]) == {0, 1}



def test_grouped_url_split_keeps_domains_disjoint_and_labels_present():
    labels = []
    groups = []
    for label, prefix in ((0, "legit"), (1, "phish")):
        for i in range(30):
            for variant in range(2):
                labels.append(label)
                groups.append(f"{prefix}-domain-{i}")
    y = np.asarray(labels, dtype=int)
    group_array = np.asarray(groups, dtype=object)

    train, validation, test = _grouped_url_splits(y, group_array)

    assert set(group_array[train]).isdisjoint(set(group_array[validation]))
    assert set(group_array[train]).isdisjoint(set(group_array[test]))
    assert set(group_array[validation]).isdisjoint(set(group_array[test]))
    assert set(y[train]) == {0, 1}
    assert set(y[validation]) == {0, 1}
    assert set(y[test]) == {0, 1}



def test_message_model_selection_prefers_f1_within_validation_fpr_guardrail():
    candidates = [
        {"model": "low_fpr_low_f1", "validation_false_positive_rate": 0.001,
         "validation_f1": 0.30, "validation_false_negative_rate": 0.70},
        {"model": "balanced", "validation_false_positive_rate": 0.02,
         "validation_f1": 0.90, "validation_false_negative_rate": 0.10},
        {"model": "high_fpr", "validation_false_positive_rate": 0.08,
         "validation_f1": 0.98, "validation_false_negative_rate": 0.02},
    ]

    assert _select_message_candidate(candidates)["model"] == "balanced"


def test_message_model_selection_falls_back_when_no_candidate_meets_fpr_guardrail():
    candidates = [
        {"model": "lower_f1", "validation_false_positive_rate": 0.08,
         "validation_f1": 0.70, "validation_false_negative_rate": 0.30},
        {"model": "higher_f1", "validation_false_positive_rate": 0.12,
         "validation_f1": 0.85, "validation_false_negative_rate": 0.15},
    ]

    assert _select_message_candidate(candidates)["model"] == "higher_f1"


def test_url_feature_cache_rebuilds_when_url_input_changes(tmp_path, monkeypatch):
    import models.training.train_all as training

    monkeypatch.setattr(
        training,
        "extract_url_features",
        lambda url: {name: float(sum(ord(char) for char in url)) for name in training.ML_FEATURES},
    )
    cache = tmp_path / "url_features.npz"

    first = _url_feature_matrix(["https://first.example/"], cache)
    second = _url_feature_matrix(["https://other.example/"], cache)

    assert first.shape == second.shape == (1, len(training.ML_FEATURES))
    assert not np.array_equal(first, second)



def test_message_holdout_removes_exact_text_and_known_pattern_overlap():
    train = pd.DataFrame([
        {"text": "KYC message from training", "pattern_id": "IN-KYC-001"},
        {"text": "Another training message", "pattern_id": "IN-UPI-001"},
    ])
    holdout = pd.DataFrame([
        {"text": "  KYC   message from training ", "pattern_id": ""},
        {"text": "New wording for known family", "pattern_id": "IN-UPI-001"},
        {"text": "Independent unseen message", "pattern_id": ""},
    ])

    filtered, removed = _filter_message_holdout_overlap(train, holdout)

    assert removed == 2
    assert filtered["text"].tolist() == ["Independent unseen message"]
