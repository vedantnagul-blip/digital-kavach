from __future__ import annotations

import csv
import sqlite3

from scripts.audit_message_validation import audit_file
from scripts.local_monitor import build_snapshot, collect_aggregates


def _create_db(path):
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TABLE prediction_logs (
            id INTEGER PRIMARY KEY, input_type TEXT, verdict TEXT, risk_score REAL,
            confidence REAL, indicators_json TEXT, model_version TEXT, created_at TEXT
        )""")
        db.execute("""CREATE TABLE model_versions (
            id TEXT PRIMARY KEY, name TEXT, version TEXT, algorithm TEXT,
            feature_set TEXT, artifact_path TEXT, model_size_bytes INTEGER,
            training_rows INTEGER, metrics_json TEXT, created_at TEXT, notes TEXT
        )""")
        db.execute(
            "INSERT INTO prediction_logs VALUES (1,'message','SAFE',0.1,0.8,'[]','v1','2026-12-23')"
        )
        db.execute(
            "INSERT INTO model_versions VALUES ('v1','message','1','lr','','',1,10,'{}','2026-12-23','')"
        )


def test_monitor_uses_aggregate_counts_only(tmp_path):
    db_path = tmp_path / "monitor.db"
    _create_db(db_path)
    aggregates = collect_aggregates(db_path)
    assert aggregates["prediction_count"] == 1
    assert aggregates["verdict_counts"] == {"SAFE": 1}
    assert aggregates["model_version_count"] == 1
    assert "content" not in str(aggregates).lower()


def test_monitor_snapshot_is_privacy_safe(tmp_path):
    db_path = tmp_path / "monitor.db"
    models = tmp_path / "models"
    models.mkdir()
    _create_db(db_path)
    snapshot = build_snapshot(db_path, models)
    serialized = str(snapshot).lower()
    assert snapshot["status"] == "ok"
    assert "privacy" in snapshot
    assert "secret message text" not in serialized


def test_validation_audit_accepts_reviewed_four_language_two_split_csv(tmp_path):
    path = tmp_path / "validation.csv"
    fields = [
        "text",
        "label",
        "language",
        "origin",
        "source_id",
        "source_revision",
        "license",
        "reviewer_id",
        "review_status",
        "split",
    ]
    rows = []
    for split in ("calibration", "test"):
        for index, language in enumerate(("en", "hi", "mr", "hinglish")):
            label = "scam" if index % 2 == 0 else "safe"
            rows.append(
                [
                    f"{split} distinct example {language}",
                    label,
                    language,
                    "public_dataset",
                    f"source-{language}",
                    "revision-1",
                    "CC-BY-4.0",
                    "reviewer-1",
                    "approved",
                    split,
                ]
            )
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(fields)
        writer.writerows(rows)
    report = audit_file(path)
    assert report["status"] == "candidate_for_manual_signoff"
    assert set(report["language_counts"]) == {"en", "hi", "mr", "hinglish"}
    assert set(report["split_language_counts"]) == {"calibration", "test"}


def test_validation_audit_rejects_synthetic_or_unreviewed_rows(tmp_path):
    path = tmp_path / "validation.csv"
    fields = [
        "text",
        "label",
        "language",
        "origin",
        "source_id",
        "source_revision",
        "license",
        "reviewer_id",
        "review_status",
        "split",
    ]
    rows = []
    for split in ("calibration", "test"):
        for index, language in enumerate(("en", "hi", "mr", "hinglish")):
            rows.append(
                [
                    f"{split} synthetic {language}",
                    "scam" if index % 2 == 0 else "safe",
                    language,
                    "synthetic",
                    "",
                    "",
                    "",
                    "",
                    "pending",
                    split,
                ]
            )
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(fields)
        writer.writerows(rows)
    assert audit_file(path)["status"] == "blocked"
