"""Phase 0 reproductions for documented v1 false negatives and parser crash.

The verdict regressions are intentionally left failing until the domain/message
layers are upgraded in their later execution phases. These inputs are synthetic
reproductions based on the examples in the upgrade brief, not real incident data.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from detection.risk_engine import RiskEngine


@pytest.fixture(scope="module")
def engine():
    return RiskEngine(log_predictions=False)


@pytest.mark.parametrize("url", [
    "http://free-gift-claim.net",
    "http://claim-your-prize-now.net/login",
    "http://netflix-billing.net",
    "http://amaz0n-offers.net",
    "http://xk2jq9-login.net/otp",
    "http://echallan-parivahan-maharashtra-gov.in",
])
def test_v1_known_phishing_url_regressions_are_not_safe(engine, url):
    result = engine.scan_url(url)
    assert result.verdict in {"SUSPICIOUS", "SCAM"}, (
        f"known v1 false negative: {url} => {result.verdict} ({result.risk_score})"
    )


def test_bracketed_echallan_notice_is_detected_and_analysis_does_not_raise(engine):
    text = (
        "TRAFFIC POLICE E-CHALLAN DEPARTMENT – FINAL LEGAL NOTICE\n"
        "Your vehicle challan is pending. Pay immediately at "
        "[http://echallan-parivahan-maharashtra-gov.in]Note: Failure to pay "
        "will result in legal action."
    )
    result = engine.scan_message(text)
    assert result.verdict == "SCAM"


@pytest.mark.parametrize("url", [
    "http://[::1]bad/path",
    "http://example.com]Note",
])
def test_malformed_url_never_escapes_public_api(engine, url):
    result = engine.scan_url(url)
    assert result.verdict == "UNVERIFIED"
    assert any(i["id"] == "ERROR_HANDLED" for i in result.matched_indicators)


def test_unexpected_detector_error_is_returned_as_unverified(engine, monkeypatch):
    def fail(_value):
        raise RuntimeError("internal details must not escape")

    monkeypatch.setattr(engine.url_detector, "analyse", fail)
    result = engine.scan_url("https://example.invalid/")
    assert result.verdict == "UNVERIFIED"
    assert result.matched_indicators[0]["id"] == "ERROR_HANDLED"
    assert "internal details" not in result.explanation


def test_cli_configures_utf8_output(monkeypatch):
    import main

    calls = []

    class FakeStream:
        def reconfigure(self, **kwargs):
            calls.append(kwargs)

    monkeypatch.setattr(main.sys, "stdout", FakeStream())
    monkeypatch.setattr(main.sys, "stderr", FakeStream())
    main._configure_stdio_utf8()
    assert calls == [
        {"encoding": "utf-8", "errors": "backslashreplace"},
        {"encoding": "utf-8", "errors": "backslashreplace"},
    ]
