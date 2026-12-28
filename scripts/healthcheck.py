#!/usr/bin/env python3
"""Privacy-safe operational health check for Digital Kavach.

Checks SQLite availability/integrity and model artifact/metadata presence.
It never loads joblib files and never reads or prints prediction payloads.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import MODELS, SETTINGS  # noqa: E402


def check_database(path: Path) -> dict:
    result = {
        "status": "fail",
        "exists": path.is_file(),
        "integrity": "not_checked",
        "required_tables": [],
        "error": None,
    }
    if not path.is_file():
        result["error"] = "database file does not exist"
        return result
    uri = "file:" + quote(str(path.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
    try:
        with sqlite3.connect(uri, uri=True, timeout=5) as db:
            integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {
                row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            required = {"prediction_logs", "model_versions"}
            missing = sorted(required - tables)
            result.update(integrity=integrity, required_tables=missing)
            result["status"] = "ok" if integrity == "ok" and not missing else "fail"
            if missing:
                result["error"] = "required database tables are missing"
    except sqlite3.Error as exc:
        result["error"] = type(exc).__name__
    return result


def check_models(directory: Path) -> dict:
    artifacts = sorted(directory.glob("*.joblib")) if directory.is_dir() else []
    entries = []
    for artifact in artifacts:
        metadata = artifact.with_name(artifact.stem + ".metadata.json")
        item = {"artifact": artifact.name, "metadata_present": metadata.is_file()}
        if metadata.is_file():
            try:
                doc = json.loads(metadata.read_text(encoding="utf-8"))
                if not isinstance(doc, dict):
                    raise ValueError("model metadata must be a JSON object")
                item["model_hash_recorded"] = bool(doc.get("model_sha256"))
                item["dataset_hashes_recorded"] = bool(doc.get("dataset_sha256"))
                item["metadata_valid"] = True
            except (OSError, json.JSONDecodeError, ValueError):
                item["metadata_valid"] = False
        else:
            item["metadata_valid"] = False
        entries.append(item)
    missing_metadata = sum(not x["metadata_valid"] for x in entries)
    return {
        "status": "ok" if not missing_metadata else ("warning" if entries else "ok"),
        "artifact_count": len(entries),
        "artifacts": entries,
        "warning_count": missing_metadata,
        "note": "Artifacts are inspected by filename only; joblib is never deserialized.",
    }


def run_healthcheck(db_path: Path, models_dir: Path) -> dict:
    database = check_database(db_path)
    models = check_models(models_dir)
    return {
        "service": "digital-kavach",
        "status": "fail"
        if database["status"] == "fail"
        else ("warning" if models["status"] == "warning" else "ok"),
        "database": database,
        "models": models,
        "privacy": "No message text, URL, sender, or prediction evidence is collected.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db-path", type=Path, default=SETTINGS.resolved_db_path())
    parser.add_argument("--models-dir", type=Path, default=MODELS)
    args = parser.parse_args()
    report = run_healthcheck(args.db_path, args.models_dir)
    print(json.dumps(report, indent=2))
    return 1 if report["status"] == "fail" else 0


if __name__ == "__main__":
    raise SystemExit(main())
