"""Regression tests for risk/verdict consistency.

These tests exercise the aggregation policy without depending on model artifacts,
network access, or the populated local threat-intelligence database.
"""

from types import SimpleNamespace

from detection import DetectionResult, Signal
from detection.risk_engine import RiskEngine


def _engine():
    engine = object.__new__(RiskEngine)
    engine.log_predictions = False
    engine.message_detector = SimpleNamespace(model_version="test-message")
    engine.url_detector = SimpleNamespace(model_version="test-url")
    return engine


def _result(signals, *, high_risk=False, guards=None):
    return DetectionResult(
        input_type="message",
        value="synthetic regression input",
        signals=signals,
        details={
            "high_risk_group_present": high_risk,
            "legitimate_context_guards": guards or [],
            "indicator_groups": ["credential", "payment"] if high_risk else [],
        },
    )


def test_high_risk_request_with_ml_warning_cannot_be_safe():
    result = _engine()._combine(
        _result(
            [
                Signal("ml_message_high", "ml", "moderate", "Model warning", "test model", 0.6, 20),
            ],
            high_risk=True,
        )
    )
    assert result.verdict == "SUSPICIOUS"
    assert result.risk_score > 29.9
    assert "corroborated by additional positive evidence" in result.explanation


def test_high_risk_request_with_embedded_link_evidence_cannot_be_safe():
    result = _engine()._combine(
        _result(
            [
                Signal(
                    "multi_group_behaviour",
                    "message_behaviour",
                    "moderate",
                    "Multiple behavioural groups",
                    "rules",
                    0.7,
                    8,
                ),
                Signal(
                    "embedded_credential_token",
                    "embedded_url",
                    "weak",
                    "Credential-like hostname",
                    "URL structure",
                    0.5,
                    5,
                ),
            ],
            high_risk=True,
        )
    )
    assert result.verdict == "SUSPICIOUS"
    assert result.risk_score > 29.9


def test_legitimate_otp_warning_is_not_promoted_by_high_risk_floor():
    result = _engine()._combine(
        _result(
            [
                Signal("ml_message_high", "ml", "moderate", "Model warning", "test model", 0.6, 20),
            ],
            high_risk=True,
            guards=["never share your otp"],
        )
    )
    assert result.verdict == "SAFE"
    assert result.risk_score <= 29.9


def test_safe_action_does_not_claim_no_indicators_when_weak_evidence_exists():
    result = _engine()._combine(
        _result(
            [
                Signal(
                    "weak_url_token",
                    "url_structure",
                    "weak",
                    "Credential-like token in URL",
                    "URL structure",
                    0.4,
                    5,
                ),
            ]
        )
    )
    assert result.verdict == "SAFE"
    assert "No scam indicators found" not in result.recommended_action
    assert "not proof" in result.recommended_action.lower()
