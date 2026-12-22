import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd
import pytest

from detection.risk_engine import RiskEngine
from detection.url_detector import URLDetector, analyse_upi_uri
from database.repository import ThreatIndex


@pytest.fixture(scope="module")
def engine():
    return RiskEngine(log_predictions=False)


@pytest.mark.parametrize("url", [
    "https://www.sbi.co.in/", "https://www.hdfcbank.com/",
    "https://www.icicibank.com/", "https://www.axisbank.com/",
    "https://completely-unrelated.example/page",
])
def test_official_and_unknown_domains_are_safe(engine, url):
    assert engine.scan_url(url).verdict == "SAFE"


@pytest.mark.parametrize("url", [
    "https://sb1.example/verify", "https://paypa1.example/login",
    "https://sbi.co.in.login-verify.example/",
    "https://phonepe-secure.example.net/refund",
    "https://192.168.1.44/secure-login.example",
])
def test_lookalike_domains_are_not_safe(engine, url):
    assert engine.scan_url(url).verdict != "SAFE"


def test_brand_in_path_is_not_impersonation(engine):
    r = engine.scan_url("https://news.example/sbi-results")
    assert r.verdict == "SAFE"
    assert not any("brand" in i["id"] for i in r.matched_indicators)


def test_http_alone_is_not_fraud(engine):
    assert engine.scan_url("http://plain-http.example.net/info").verdict == "SAFE"


def test_https_does_not_prove_safety():
    # A verified threat match on an HTTPS URL must still be SCAM.
    idx = ThreatIndex()
    idx.phishing_urls = {"https://secure-login.example/": {
        "category": "verified_phishing", "source": "test", "confidence": 0.95}}
    from detection.url_detector import URLDetector
    from detection.risk_engine import RiskEngine
    e = RiskEngine(index=idx, log_predictions=False)
    e.url_detector = URLDetector(idx)
    assert e.scan_url("https://secure-login.example/").verdict == "SCAM"


def test_verified_phishing_feed_match_is_scam(engine):
    feed_path = Path(__file__).resolve().parents[1] / "data/processed/phishtank_verified.csv"
    if not feed_path.exists():
        pytest.skip("optional local PhishTank feed is not present in a clean checkout")
    pt = pd.read_csv(feed_path, dtype=str, nrows=1)
    if pt.empty:
        pytest.skip("no verified feed records")
    r = engine.scan_url(pt["url"].iloc[0])
    assert r.verdict == "SCAM"
    assert r.confidence >= 0.9


@pytest.mark.parametrize("value", ["", "not-a-url", "http:///missing-host", "   "])
def test_malformed_and_empty_urls_do_not_crash(engine, value):
    r = engine.scan_url(value)
    assert r.verdict == "SAFE"
    assert 0 <= r.risk_score <= 100


def test_upi_qr_payload_is_payment_intent_not_a_scam(engine):
    r = engine.scan_qr_payload("upi://pay?pa=merchant@ybl&am=250&cu=INR")
    assert r.verdict == "SAFE"
    res = analyse_upi_uri("upi://pay?pa=merchant@ybl&am=250&cu=INR")
    assert res.details["kind"] == "upi_intent"


def test_offline_operation_no_network(monkeypatch):
    import requests

    def forbidden(*a, **k):
        raise AssertionError("network access attempted during scanning")
    monkeypatch.setattr(requests, "get", forbidden)
    monkeypatch.setattr(requests, "post", forbidden)
    e = RiskEngine(log_predictions=False)
    assert e.scan_url("https://sbi.co.in/").verdict == "SAFE"
    assert e.scan_message("Your OTP is 482913. Never share this code.").verdict == "SAFE"


def test_userinfo_url_cannot_be_classified_safe(engine):
    # The host is attacker.example; trusted.example is merely user-info before @.
    r = engine.scan_url("https://trusted.example@attacker.example/login")
    assert r.verdict == "SUSPICIOUS"
    assert any(i["id"] == "at_symbol_in_url" for i in r.matched_indicators)


def test_cyrillic_paypal_homoglyph_url_is_not_safe(engine):
    result = engine.scan_url("https://раураl.example/login")
    assert result.verdict != "SAFE"

@pytest.mark.parametrize("url", [
    "https://xn--pple-43d.example/login",
    "https://раураl.example/login",
    "https://example.com./account",
    "https://example.com:8443/login",
    "https://[2001:db8::1]/login",
    "https://example.com/%ZZ",
    "https://example.com/%E0%A4%A",
    "https://example.com/?next=https%3A%2F%2Fattacker.example%2Flogin",
    "https://trusted.example@attacker.example:9443/login",
])
def test_adversarial_url_shapes_are_bounded_and_do_not_crash(engine, url):
    result = engine.scan_url(url)
    assert result.verdict in {"SAFE", "SUSPICIOUS", "SCAM"}
    assert 0 <= result.risk_score <= 100
    assert isinstance(result.details, dict)


def test_unicode_dot_and_whitespace_inputs_do_not_crash(engine):
    for url in ("https://example。com/login", "https://example.com/\nlogin"):
        result = engine.scan_url(url)
        assert result.verdict in {"SAFE", "SUSPICIOUS", "SCAM"}
        assert 0 <= result.risk_score <= 100
