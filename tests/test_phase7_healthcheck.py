from __future__ import annotations

import sqlite3

from scripts.healthcheck import run_healthcheck


def _database(path):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE prediction_logs (id INTEGER PRIMARY KEY)")
        db.execute("CREATE TABLE model_versions (id TEXT PRIMARY KEY)")


def test_healthcheck_reports_healthy_database_without_models(tmp_path):
    db = tmp_path / "healthy.sqlite3"
    _database(db)
    result = run_healthcheck(db, tmp_path / "models")
    assert result["status"] == "ok"
    assert result["database"]["integrity"] == "ok"
    assert result["models"]["artifact_count"] == 0
    assert "No message text" in result["privacy"]


def test_healthcheck_fails_for_missing_database(tmp_path):
    result = run_healthcheck(tmp_path / "missing.sqlite3", tmp_path / "models")
    assert result["status"] == "fail"
    assert result["database"]["error"] == "database file does not exist"


def test_healthcheck_warns_when_model_metadata_is_missing(tmp_path):
    db = tmp_path / "healthy.sqlite3"
    _database(db)
    models = tmp_path / "models"
    models.mkdir()
    (models / "message_model.joblib").write_bytes(b"not-loaded-by-healthcheck")
    result = run_healthcheck(db, models)
    assert result["status"] == "warning"
    assert result["models"]["warning_count"] == 1
    assert result["models"]["artifacts"][0]["metadata_present"] is False


def test_healthcheck_reports_corrupt_database(tmp_path):
    db = tmp_path / "corrupt.sqlite3"
    db.write_bytes(b"not a sqlite database")
    result = run_healthcheck(db, tmp_path / "models")
    assert result["status"] == "fail"
    assert result["database"]["status"] == "fail"


def test_healthcheck_warns_on_malformed_model_metadata(tmp_path):
    db = tmp_path / "healthy.sqlite3"
    _database(db)
    models = tmp_path / "models"
    models.mkdir()
    (models / "url_model.joblib").write_bytes(b"never-deserialized")
    (models / "url_model.metadata.json").write_text("[]", encoding="utf-8")
    result = run_healthcheck(db, models)
    assert result["status"] == "warning"
    assert result["models"]["artifacts"][0]["metadata_valid"] is False
