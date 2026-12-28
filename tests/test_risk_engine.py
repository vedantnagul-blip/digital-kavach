import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from config.settings import KB, SETTINGS
from database.repository import Repository
from datasets.validators import validate_csv
from detection.risk_engine import RiskEngine
from threat_intelligence import openphish, urlhaus


def _has_expected_database_schema(db_path: Path) -> bool:
    """Check an existing SQLite file read-only before treating it as populated."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as connection:
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    return {"datasets", "threat_indicators"}.issubset(tables)


@pytest.fixture(scope="module")
def engine():
    return RiskEngine(log_predictions=False)


def test_all_three_verdicts_are_reachable(engine):
    verdicts = {
        engine.scan_message("Your OTP is 482913. Never share this code.").verdict,
        engine.scan_url("https://sb1.example/verify").verdict,
        engine.scan_message(
            "This is CBI. A case is registered against you. Stay on the video call, do not tell anyone, and transfer the security deposit."
        ).verdict,
    }
    assert verdicts == {"SAFE", "SUSPICIOUS", "SCAM"}


def test_result_contains_all_required_fields(engine):
    r = engine.scan_message("Share your OTP and pay the fee now at http://bit.ly/x")
    d = r.as_dict()
    for k in (
        "risk_score",
        "verdict",
        "matched_indicators",
        "explanation",
        "evidence_sources",
        "confidence",
        "recommended_action",
    ):
        assert k in d and d[k] is not None
    assert 0 <= r.risk_score <= 100 and 0 <= r.confidence <= 0.95
    assert r.recommended_action


def test_four_evidence_dimensions_are_separate(engine):
    r = engine.scan_message("Your OTP is 482913. Never share this code.", sender="SBIINB")
    assert set(r.dimensions) == {
        "message_content_risk",
        "domain_reputation_risk",
        "sender_authenticity_risk",
        "verified_threat_intelligence",
    }
    assert r.dimensions["sender_authenticity_risk"] == 0.0
    assert r.sender_authenticity != "not_applicable"


def test_confidence_is_not_presented_as_fraud_probability(engine):
    r = engine.scan_message("Share your OTP and pay the fee now.")
    assert "not proof" in r.explanation.lower() or "signal" in r.explanation.lower()


def test_verified_threat_intelligence_is_separate_from_ml(engine):
    r = engine.scan_message("Hello, how are you?")
    assert r.dimensions["verified_threat_intelligence"] == 0.0


def test_knowledge_base_schema_and_synthetic_marking():
    kb = json.loads((KB / "indian_scam_patterns.json").read_text(encoding="utf-8"))
    assert kb["pattern_count"] == len(kb["patterns"]) >= 20
    for p in kb["patterns"]:
        for k in (
            "id",
            "category",
            "description",
            "examples",
            "language",
            "indicators",
            "behavioural_characteristics",
            "detection_conditions",
            "risk_level",
            "confidence",
            "source",
            "verification_status",
            "last_updated",
        ):
            assert k in p, (p["id"], k)
        assert p["detection_conditions"]["never_fire_on_single_keyword"] is True
        assert {"en", "hi", "mr"}.issubset(set(p["language"]))
        assert all(e["example_origin"].startswith("synthetic") for e in p["examples"])


def test_empty_database_is_not_mistaken_for_populated(tmp_path):
    empty_db = tmp_path / "empty.db"
    sqlite3.connect(empty_db).close()
    assert _has_expected_database_schema(empty_db) is False


def test_database_has_expected_tables_and_provenance():
    db_path = SETTINGS.resolved_db_path()
    if (
        not db_path.exists()
        or db_path.stat().st_size == 0
        or not _has_expected_database_schema(db_path)
    ):
        pytest.skip("populated local intelligence database is not present")
    counts = Repository().counts()
    for t in (
        "datasets",
        "dataset_records",
        "threat_indicators",
        "verified_domains",
        "phishing_urls",
        "malware_urls",
        "brand_domains",
        "scam_patterns",
        "scam_messages",
        "model_versions",
        "prediction_logs",
        "update_history",
    ):
        assert t in counts
    assert counts["threat_indicators"] > 1000
    assert counts["scam_patterns"] >= 20


def test_failed_feed_updates_are_reported_not_faked():
    r = urlhaus.collect()
    assert r.status == "disabled" and r.record_count == 0
    assert "410" in " ".join(r.errors)
    o = openphish.collect()
    # disabled unless the non-commercial opt-in env var is explicitly set
    assert o.status in ("disabled", "ok")
    assert validate_csv(Path("/nonexistent/file.csv"), "missing").ok is False


def test_download_retry_limit_and_failure(monkeypatch, tmp_path):
    import requests

    import datasets.downloaders as dl

    calls = {"n": 0}

    def fail(*a, **k):
        calls["n"] += 1
        raise requests.ConnectionError("simulated offline")

    monkeypatch.setattr(dl.requests, "get", fail)
    monkeypatch.setattr(dl.time, "sleep", lambda *_: None)
    res = dl.download("https://example.invalid/feed.csv", tmp_path / "feed.csv", "test", force=True)
    assert res.status == "failed"
    assert calls["n"] == 3  # 1 initial + 2 retries, per configured limit
    assert not (tmp_path / "feed.csv").exists()


def test_corrupted_database_update_is_rejected_and_previous_db_kept(monkeypatch, tmp_path):
    db_path = SETTINGS.resolved_db_path()
    if (
        not db_path.exists()
        or db_path.stat().st_size == 0
        or not _has_expected_database_schema(db_path)
    ):
        pytest.skip("populated local intelligence database is not present")
    import scripts.update_intelligence as ui

    before = Repository().counts()["threat_indicators"]
    fake = tmp_path / "processed"
    fake.mkdir()
    (fake / "phishtank_verified.csv").write_text("this,is,not,valid\n\x00\x00", encoding="utf-8")
    for name in (
        "url_dataset.csv",
        "sms_messages.csv",
        "indian_messages.csv",
        "tranco_domains.csv",
    ):
        (fake / name).write_text("url,label\nhttp://a.example,1\n", encoding="utf-8")
    monkeypatch.setattr(ui, "PROC", fake)
    r = ui.apply_update("99999999.1", dry_run=True)
    assert r["status"] == "rejected_invalid_sources"
    assert r["validation_errors"]
    assert Repository().counts()["threat_indicators"] == before
