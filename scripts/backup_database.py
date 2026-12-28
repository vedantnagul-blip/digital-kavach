#!/usr/bin/env python3
"""Create and verify a consistent SQLite backup using SQLite's backup API."""

from __future__ import annotations

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path

from config.settings import SETTINGS


def backup_database(source: Path, destination: Path) -> dict[str, object]:
    source = Path(source)
    destination = Path(destination)
    if not source.is_file():
        raise FileNotFoundError(f"Database does not exist: {source}")
    if source.resolve() == destination.resolve():
        raise ValueError("Backup destination must differ from the source database")

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    if temporary.exists():
        temporary.unlink()
    try:
        source_uri = f"file:{source.resolve().as_posix()}?mode=ro"
        with closing(sqlite3.connect(source_uri, uri=True)) as src:
            with closing(sqlite3.connect(temporary)) as dst:
                src.backup(dst)
                check = dst.execute("PRAGMA integrity_check").fetchone()
                if not check or check[0] != "ok":
                    raise sqlite3.DatabaseError(f"Backup integrity check failed: {check}")
                dst.commit()
        # Both SQLite connections are closed before replacing the destination.
        # Windows does not permit renaming an open database file.
        temporary.replace(destination)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise

    destination_uri = f"file:{destination.resolve().as_posix()}?mode=ro"
    with closing(sqlite3.connect(destination_uri, uri=True)) as verify:
        integrity = verify.execute("PRAGMA integrity_check").fetchone()
        tables = verify.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
    if not integrity or integrity[0] != "ok":
        raise sqlite3.DatabaseError(f"Written backup failed integrity check: {integrity}")
    return {
        "destination": str(destination),
        "bytes": destination.stat().st_size,
        "integrity": integrity[0],
        "table_count": int(tables),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=SETTINGS.resolved_db_path())
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = backup_database(args.source, args.output)
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
