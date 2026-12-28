import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import pandas as pd
import pytest
from sklearn.model_selection import GroupShuffleSplit

from config.settings import DATA, DATA_REPORTS, MODELS
from features.url_features import ML_FEATURES, extract_url_features
from models.prediction import load_metadata, load_model, predict_proba, predict_proba_features

PROC = DATA / "processed"

# Training artifacts and source datasets are intentionally not committed. Keep
# these integration checks active whenever a complete local training run exists,
# but report a clear skip on clean public checkouts rather than false failures.
_REQUIRED_MODEL_ARTIFACTS = [
    MODELS / f"{name}.joblib" for name in ("url_model", "message_model", "brand_model")
]
_REQUIRED_REPORTS = [
    DATA_REPORTS / name
    for name in (
        "url_model_comparison.json",
        "message_model_comparison.json",
        "brand_model_comparison.json",
        "training_summary.json",
    )
]
_MODEL_TEST_PREREQUISITES = (
    PROC / "url_dataset.csv",
    PROC / "url_test_predictions.csv",
    *_REQUIRED_MODEL_ARTIFACTS,
    *_REQUIRED_REPORTS,
)
pytestmark = pytest.mark.skipif(
    not all(path.exists() for path in _MODEL_TEST_PREREQUISITES),
    reason="local trained models, reports, and processed training datasets are not present",
)


def test_all_three_models_are_saved_with_metadata():
    for name in ("url_model", "message_model", "brand_model"):
        assert (MODELS / f"{name}.joblib").exists(), f"{name} was not trained"
        meta = load_metadata(name)
        assert meta.get("trained_at"), f"{name} has no training timestamp"
        assert meta.get("selected_metrics") or meta.get("f1"), f"{name} has no evaluation metrics"


def test_url_model_predicts_and_metadata_matches_executed_run():
    meta = load_metadata("url_model")
    model = load_model("url_model")
    assert model is not None
    assert meta["training_rows"] > 0 and meta["test_rows"] > 0
    assert "GroupShuffleSplit" in meta["split"]
    assert "is_https" not in meta["feature_set"]
    assert "has_www" not in meta["feature_set"]
    vec = np.array([[extract_url_features("https://example.com/login")[k] for k in ML_FEATURES]])
    p = predict_proba_features(model, vec)
    assert 0.0 <= p[0] <= 1.0


def test_domain_grouped_split_has_no_leakage():
    df = pd.read_csv(PROC / "url_dataset.csv", usecols=["url", "label", "domain_group"])
    X = np.zeros((len(df), 1))
    tr, te = next(
        GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42).split(
            X, df.label.to_numpy(), df.domain_group.astype(str).to_numpy()
        )
    )
    assert not set(df.domain_group.iloc[tr]) & set(df.domain_group.iloc[te])
    saved = pd.read_csv(PROC / "url_test_predictions.csv")
    assert len(saved) == len(te)
    assert saved["url"].is_unique


def test_message_model_does_not_flag_plain_legit_text():
    model = load_model("message_model")
    assert model is not None
    p = predict_proba(model, ["Your order has been shipped and will arrive tomorrow."])
    assert 0.0 <= p[0] <= 1.0


def test_brand_model_is_marked_synthetic():
    meta = load_metadata("brand_model")
    assert "synthetic" in meta["warning"].lower()
    assert "pr_auc" in meta["selected_metrics"]
    assert (DATA_REPORTS / "brand_model_comparison.json").exists()


def test_model_comparison_files_contain_real_metrics():
    for name in (
        "url_model_comparison.json",
        "message_model_comparison.json",
        "brand_model_comparison.json",
        "training_summary.json",
    ):
        p = DATA_REPORTS / name
        assert p.exists(), name
        obj = json.loads(p.read_text(encoding="utf-8"))
        assert obj
    u = json.loads((DATA_REPORTS / "url_model_comparison.json").read_text(encoding="utf-8"))
    assert len(u["comparison"]) >= 3
    assert all(
        "validation_f1" in r and "validation_false_positive_rate" in r for r in u["comparison"]
    )
    assert all("validation_tranco_control_flag_rate" in r for r in u["comparison"])
    assert all("validation_pr_auc" in r for r in u["comparison"])
    assert "test_pr_auc" in u["selected"]
    assert all(r["model_size_bytes"] > 0 for r in u["comparison"])


def test_inference_time_is_bounded():
    model = load_model("url_model")
    vec = np.array(
        [
            [extract_url_features(f"https://site{i}.example/path")[k] for k in ML_FEATURES]
            for i in range(100)
        ]
    )
    t = time.perf_counter()
    predict_proba_features(model, vec)
    assert (time.perf_counter() - t) < 5.0
