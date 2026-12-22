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
