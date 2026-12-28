"""Threat-intelligence URL/domain scope regression tests."""

import sqlite3
from types import SimpleNamespace

from database import repository
from database.repository import ThreatIndex


def _make_index_db(path):
    with sqlite3.connect(path) as con:
        con.execute(
            """CREATE TABLE threat_indicators (
                indicator_type TEXT,
                normalized_value TEXT,
                value TEXT,
                category TEXT,
                source TEXT,
                confidence REAL,
                evidence_url TEXT,
                verification_status TEXT,
                domain TEXT
            )"""
        )
        con.executemany(
            "INSERT INTO threat_indicators VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "url",
                    "https://shared.example/malicious-login",
                    "https://shared.example/malicious-login",
                    "verified_phishing",
                    "PhishTank",
                    0.95,
                    "",
                    "community_verified",
                    "shared.example",
                ),
                (
                    "domain",
                    "explicit-bad.example",
                    "explicit-bad.example",
                    "verified_phishing",
                    "Curated domain blocklist",
                    0.99,
                    "",
                    "verified",
                    "explicit-bad.example",
                ),
            ],
        )


def test_verified_url_does_not_promote_its_entire_domain_to_phishing(tmp_path, monkeypatch):
    db_path = tmp_path / "threats.sqlite3"
    _make_index_db(db_path)
    monkeypatch.setattr(
        repository,
        "SETTINGS",
        SimpleNamespace(resolved_db_path=lambda: str(db_path)),
    )

    index = ThreatIndex.load(db_available=True)

    exact = index.lookup("https://shared.example/malicious-login")
    sibling = index.lookup("https://shared.example/account/home")

    assert "verified_phishing" in exact
    assert "verified_phishing_domain" not in sibling
    assert sibling == {}


def test_explicit_domain_indicator_remains_domain_scoped(tmp_path, monkeypatch):
    db_path = tmp_path / "threats.sqlite3"
    _make_index_db(db_path)
    monkeypatch.setattr(
        repository,
        "SETTINGS",
        SimpleNamespace(resolved_db_path=lambda: str(db_path)),
    )

    index = ThreatIndex.load(db_available=True)

    assert "verified_phishing_domain" in index.lookup("https://explicit-bad.example/")
