from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from scripts.backup_database import backup_database


def test_sqlite_backup_is_consistent_and_readable(tmp_path: Path):
    source = tmp_path / "source.sqlite3"
    destination = tmp_path / "backups" / "copy.sqlite3"
    with sqlite3.connect(source) as con:
        con.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        con.execute("INSERT INTO sample(value) VALUES ('safe test record')")

    report = backup_database(source, destination)

    assert report["integrity"] == "ok"
    assert report["table_count"] == 1
    assert report["bytes"] > 0
    with sqlite3.connect(destination) as con:
        assert con.execute("SELECT value FROM sample").fetchone()[0] == "safe test record"


def test_backup_refuses_missing_source(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        backup_database(tmp_path / "missing.sqlite3", tmp_path / "backup.sqlite3")


def test_backup_refuses_same_source_and_destination(tmp_path: Path):
    source = tmp_path / "source.sqlite3"
    sqlite3.connect(source).close()
    with pytest.raises(ValueError):
        backup_database(source, source)


def test_backup_does_not_leave_temporary_file_after_failure(tmp_path: Path):
    source = tmp_path / "source.sqlite3"
    destination = tmp_path / "copy.sqlite3"
    sqlite3.connect(source).close()
    # Destination parent is intentionally replaced by a regular file.
    destination.write_text("not a directory", encoding="utf-8")
    with pytest.raises((FileExistsError, NotADirectoryError, OSError)):
        backup_database(source, destination / "backup.sqlite3")
    assert not (tmp_path / "copy.sqlite3" / "backup.sqlite3.tmp").exists()


def test_scan_input_limits_reject_oversized_payloads():
    from detection.risk_engine import MAX_MESSAGE_CHARS, MAX_QR_CHARS, MAX_URL_CHARS, RiskEngine

    engine = RiskEngine(log_predictions=False)
    with pytest.raises(ValueError, match="Message"):
        engine.scan_message("x" * (MAX_MESSAGE_CHARS + 1))
    with pytest.raises(ValueError, match="URL"):
        engine.scan_url("x" * (MAX_URL_CHARS + 1))
    with pytest.raises(ValueError, match="QR payload"):
        engine.scan_qr_payload("x" * (MAX_QR_CHARS + 1))


def test_scan_rejects_non_string_values():
    from detection.risk_engine import RiskEngine

    engine = RiskEngine(log_predictions=False)
    with pytest.raises(TypeError, match="Message"):
        engine.scan_message(123)  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["../outside", "folder/model", "..", "model.joblib", ""])
def test_model_loader_rejects_path_traversal_names(name):
    from models.prediction import load_metadata, load_model

    with pytest.raises(ValueError, match="Invalid model name"):
        load_model(name)
    with pytest.raises(ValueError, match="Invalid model name"):
        load_metadata(name)


def test_restore_database_recreates_verified_database(tmp_path: Path):
    from scripts.restore_database import restore_database

    source = tmp_path / "source.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    restored = tmp_path / "restored.sqlite3"
    with sqlite3.connect(source) as con:
        con.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        con.executemany("INSERT INTO records(value) VALUES (?)", [("one",), ("two",)])
    backup_database(source, backup)

    report = restore_database(backup, restored)

    assert report["integrity"] == "ok"
    assert report["table_count"] == 1
    with sqlite3.connect(restored) as con:
        assert con.execute("SELECT value FROM records ORDER BY id").fetchall() == [
            ("one",),
            ("two",),
        ]


def test_restore_refuses_missing_or_same_path(tmp_path: Path):
    from scripts.restore_database import restore_database

    missing = tmp_path / "missing.sqlite3"
    with pytest.raises(FileNotFoundError):
        restore_database(missing, tmp_path / "restored.sqlite3")
    backup = tmp_path / "backup.sqlite3"
    sqlite3.connect(backup).close()
    with pytest.raises(ValueError):
        restore_database(backup, backup)


def test_restore_rejects_corrupt_backup_without_replacing_destination(tmp_path: Path):
    from scripts.restore_database import restore_database

    backup = tmp_path / "corrupt.sqlite3"
    backup.write_bytes(b"not a sqlite database")
    destination = tmp_path / "existing.sqlite3"
    destination.write_text("preserve existing content", encoding="utf-8")
    with pytest.raises(sqlite3.DatabaseError):
        restore_database(backup, destination)
    assert destination.read_text(encoding="utf-8") == "preserve existing content"
    assert not (tmp_path / "existing.sqlite3.restore.tmp").exists()
