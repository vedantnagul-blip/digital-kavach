from __future__ import annotations

from detection.message_detector import extract_message_urls
from detection.risk_engine import RiskEngine


def test_message_url_extraction_handles_markdown_and_trailing_punctuation():
    text = "Check [https://hdfc-security-login.net](https://hdfc-security-login.net), and visit example.com/login."
    found = extract_message_urls(text)
    assert "https://hdfc-security-login.net" in found
    assert "example.com/login" in found
    assert all(not value.endswith((",", ".", ")")) for value in found)
    uppercase = extract_message_urls("Open HTTPS://EXAMPLE.COM/login (carefully).")
    assert uppercase == ["HTTPS://EXAMPLE.COM/login"]


def test_unknown_domain_is_unverified_not_safe():
    engine = RiskEngine(log_predictions=False)
    result = engine.scan_url("https://unlisted-domain-check-92831.com/login")
    assert result.verdict == "UNVERIFIED"
    assert not any(
        item["id"] == "domain_lure_vocabulary"
        for item in result.matched_indicators
    ), "A generic /login path must not be treated as domain-name lure evidence"


def test_fake_government_domain_is_high_risk():
    engine = RiskEngine(log_predictions=False)
    result = engine.scan_url("https://parivahan-echallan-check.example/login")
    assert result.verdict == "SCAM"
    assert any(item["id"] == "fake_government_domain" for item in result.matched_indicators)


def test_parser_failure_returns_unverified_instead_of_crashing():
    engine = RiskEngine(log_predictions=False)
    result = engine.scan_url("http://[")
    assert result.verdict == "UNVERIFIED"
    assert any(item["id"] == "ERROR_HANDLED" for item in result.matched_indicators)


def test_echallan_message_link_convergence_is_detected():
    engine = RiskEngine(log_predictions=False)
    message = (
        "E-challan notice from traffic police. Final legal notice: pay the challan now "
        "to avoid court action. https://parivahan-echallan-check.example/pay"
    )
    result = engine.scan_message(message)
    assert result.verdict == "SCAM"
    assert any(item["id"] == "pattern_IN-ECHALLAN-001" for item in result.matched_indicators)
