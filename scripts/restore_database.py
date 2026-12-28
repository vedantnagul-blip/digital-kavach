#!/usr/bin/env python3
"""Restore a verified SQLite backup atomically into a destination database."""

from __future__ import annotations

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path

from config.settings import SETTINGS


def _integrity(path: Path) -> tuple[str, int]:
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as con:
        result = con.execute("PRAGMA integrity_check").fetchone()
        tables = con.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
    return (str(result[0]) if result else "missing result", int(tables))


def restore_database(backup: Path, destination: Path) -> dict[str, object]:
    backup = Path(backup)
    destination = Path(destination)
    if not backup.is_file():
        raise FileNotFoundError(f"Backup does not exist: {backup}")
    if backup.resolve() == destination.resolve():
        raise ValueError("Restore destination must differ from the backup")

    integrity, tables = _integrity(backup)
    if integrity != "ok":
        raise sqlite3.DatabaseError(f"Backup integrity check failed: {integrity}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".restore.tmp")
    if temporary.exists():
        temporary.unlink()
    try:
        # SQLite backup API gives a consistent copy even if the source is in WAL mode.
        with closing(
            sqlite3.connect(f"file:{backup.resolve().as_posix()}?mode=ro", uri=True)
        ) as src:
            with closing(sqlite3.connect(temporary)) as dst:
                src.backup(dst)
                dst.commit()
        restored_integrity, restored_tables = _integrity(temporary)
        if restored_integrity != "ok" or restored_tables != tables:
            raise sqlite3.DatabaseError(
                f"Restored database verification failed: integrity={restored_integrity}, "
                f"tables={restored_tables}, expected_tables={tables}"
            )
        # Replace only after the temporary restore has passed integrity checks.
        temporary.replace(destination)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise

    final_integrity, final_tables = _integrity(destination)
    if final_integrity != "ok" or final_tables != tables:
        raise sqlite3.DatabaseError("Final restored database failed verification")
    return {
        "destination": str(destination),
        "bytes": destination.stat().st_size,
        "integrity": final_integrity,
        "table_count": final_tables,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=SETTINGS.resolved_db_path())
    args = parser.parse_args()
    print(restore_database(args.backup, args.output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
