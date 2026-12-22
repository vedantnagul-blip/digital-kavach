"""Leakage-control tests for message-model training splits."""
import numpy as np
import pandas as pd

from models.training.train_all import _grouped_message_splits, _grouped_url_splits, _message_group_keys


def test_synthetic_message_variants_are_grouped_by_language_and_category():
    frame = pd.DataFrame([
        {"text": "KYC link scam one", "origin": "synthetic", "language": "hi", "category": "bank_scam"},
        {"text": "KYC link scam two", "origin": "synthetic", "language": "hi", "category": "bank_scam"},
        {"text": "KYC link scam three", "origin": "synthetic", "language": "mr", "category": "bank_scam"},
        {"text": "Unique real SMS", "origin": "real", "language": "en", "category": "unknown"},
    ])
    groups = _message_group_keys(frame)

    assert groups[0] == groups[1]
    assert groups[0] != groups[2]
    assert groups[3].startswith("real:")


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
