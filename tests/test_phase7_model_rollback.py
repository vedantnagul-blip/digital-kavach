from __future__ import annotations

import hashlib
import json

import pytest

from models.release_manager import archive_current_models, restore_model_release


def test_archive_and_restore_model_release(tmp_path):
    models = tmp_path / "models"
    releases = tmp_path / "releases"
    snapshots = tmp_path / "snapshots"
    models.mkdir()
    artifact = models / "message_model.joblib"
    metadata = models / "message_model.metadata.json"
    artifact.write_bytes(b"version-one-model")
    metadata.write_text('{"version":"one"}', encoding="utf-8")

    archive_current_models(models, releases, "known-good-1")
    original_hash = hashlib.sha256(artifact.read_bytes()).hexdigest()
    artifact.write_bytes(b"broken-new-model")
    metadata.write_text('{"version":"broken"}', encoding="utf-8")

    result = restore_model_release(models, releases, "known-good-1", snapshots)
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == original_hash
    assert json.loads(metadata.read_text(encoding="utf-8"))["version"] == "one"
    assert result["pre_rollback_snapshot"].startswith("pre-rollback-")
    assert (snapshots / result["pre_rollback_snapshot"] / "manifest.json").is_file()


def test_rollback_refuses_tampered_release(tmp_path):
    models = tmp_path / "models"
    releases = tmp_path / "releases"
    snapshots = tmp_path / "snapshots"
    models.mkdir()
    (models / "message_model.joblib").write_bytes(b"model")
    archive_current_models(models, releases, "release-1")
    (releases / "release-1" / "message_model.joblib").write_bytes(b"tampered")
    with pytest.raises(ValueError):
        restore_model_release(models, releases, "release-1", snapshots)


def test_release_id_rejects_path_traversal(tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    (models / "message_model.joblib").write_bytes(b"model")
    with pytest.raises(ValueError):
        archive_current_models(models, tmp_path / "releases", "../outside")
