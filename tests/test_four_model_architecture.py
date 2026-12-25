from detection import Signal
from detection.evidence_aggregator import EvidenceAggregator


def test_evidence_aggregator_preserves_unknown_url_and_separates_models():
    result = EvidenceAggregator().aggregate(
        risk_score=10, input_type="url", signals=[],
        details={"ml_score": 0.2}, positive_allowlist=False,
    )
    assert result.verdict == "UNVERIFIED"
    assert result.risk_score == 10
    assert result.model_outputs["url_model"] == 0.2
    assert result.model_outputs["message_model"] is None
    assert result.model_outputs["category_model"] is None


def test_category_prediction_is_diagnostic_not_fraud_evidence():
    result = EvidenceAggregator().aggregate(
        risk_score=0, input_type="message", signals=[],
        details={"category_prediction": {"category": "upi_fraud", "score": 0.99}},
    )
    assert result.verdict == "SAFE"
    assert result.risk_score == 0
    assert "category alone is not evidence" in " ".join(result.uncertainty)


def test_verified_signal_is_reported_as_independent_evidence():
    signal = Signal("known_bad", "verified_threat_intelligence", "verified",
                    "Verified threat match", "test-feed", 1.0, 100)
    result = EvidenceAggregator().aggregate(
        risk_score=100, input_type="url", signals=[signal], details={}
    )
    assert result.verdict == "SCAM"
    assert "verified_threat_intelligence" in result.evidence_groups
