"""Reproducibility and provenance manifest tests."""
import json

import pytest

from datasets.preprocessing import PREPROCESSING_VERSION
from models.training.train_all import _training_provenance


def test_training_provenance_records_hashes_versions_and_source_terms(tmp_path):
    dataset = tmp_path / "training.csv"
    model = tmp_path / "model.joblib"
    dataset.write_text("text,label\na,1\n", encoding="utf-8")
    model.write_bytes(b"trusted-test-model-bytes")

    manifest = _training_provenance([dataset], model, ["sms_spam_collection"])

    assert manifest["schema_version"] == 2
    assert manifest["preprocessing_version"] == PREPROCESSING_VERSION
    assert manifest["dataset_manifest"][0]["file_name"] == "training.csv"
    assert len(manifest["dataset_manifest"][0]["sha256"]) == 64
    assert manifest["source_manifest"][0]["source_key"] == "sms_spam_collection"
    assert manifest["source_manifest"][0]["licence"]
    assert len(manifest["model_sha256"]) == 64


def test_training_provenance_rejects_missing_dataset(tmp_path):
    model = tmp_path / "model.joblib"
    model.write_bytes(b"model")

    with pytest.raises(FileNotFoundError, match="Training dataset missing"):
        _training_provenance([tmp_path / "missing.csv"], model)


def test_training_provenance_rejects_unknown_source_key(tmp_path):
    dataset = tmp_path / "training.csv"
    model = tmp_path / "model.joblib"
    dataset.write_text("x", encoding="utf-8")
    model.write_bytes(b"model")

    with pytest.raises(ValueError, match="Unknown dataset source"):
        _training_provenance([dataset], model, ["not-a-registered-source"])
