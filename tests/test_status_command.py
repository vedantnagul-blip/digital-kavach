"""Regression tests for CLI status on a fresh SQLite database."""

import json
import os
import subprocess
import sys
from pathlib import Path


def test_status_initializes_fresh_database(tmp_path: Path) -> None:
    db_path = tmp_path / "fresh-status.sqlite3"
    env = os.environ.copy()
    env["DK_DB_PATH"] = str(db_path)

    result = subprocess.run(
        [sys.executable, "main.py", "status"],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["database_tables"]["datasets"] == 0
    assert payload["database_tables"]["update_history"] == 0
    assert db_path.is_file()
