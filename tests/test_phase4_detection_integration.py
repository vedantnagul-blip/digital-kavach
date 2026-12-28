"""Phase 4 integration regressions for risk aggregation and input routing."""

from __future__ import annotations

import pytest

from detection import DetectionResult, Signal
from detection.risk_engine import RiskEngine


def test_diagnostic_message_ml_score_is_not_scored_without_an_emitted_signal():
    engine = object.__new__(RiskEngine)
    result = DetectionResult(
        "message",
        "ordinary text",
        [],
        {"ml_score": 0.99, "ml_note": "diagnostic only"},
    )

    dimensions = engine._dimensions(result)

    assert dimensions["message_content_risk"] == 0.0


def test_message_ml_signal_is_counted_once_not_again_from_diagnostic_score():
    engine = object.__new__(RiskEngine)
    result = DetectionResult(
        "message",
        "model-flagged text",
        [Signal("ml_message_high", "ml", "moderate", "model signal", "test model", 0.6, 20)],
        {"ml_score": 0.99},
    )

    dimensions = engine._dimensions(result)

    assert dimensions["message_content_risk"] == 20.0


@pytest.fixture(scope="module")
def engine():
    return RiskEngine(log_predictions=False)


def test_uppercase_https_qr_payload_is_routed_as_url(engine):
    result = engine.scan_qr_payload("HTTPS://example.com/account")

    assert result.input_type == "url"


def test_bare_domain_qr_payload_is_routed_as_url(engine):
    result = engine.scan_qr_payload("example.com/account")

    assert result.input_type == "url"


def test_auto_mode_routes_bare_domain_as_url(engine):
    result = engine.scan("example.com/account", input_type="auto")

    assert result.input_type == "url"


def test_qr_plain_text_still_uses_message_analysis(engine):
    result = engine.scan_qr_payload("Your parcel is delayed. Pay the release fee now.")

    assert result.input_type == "message"


def test_unsupported_input_type_is_rejected(engine):
    with pytest.raises(ValueError, match="Unsupported input_type"):
        engine.scan("example.com", input_type="unknown")
