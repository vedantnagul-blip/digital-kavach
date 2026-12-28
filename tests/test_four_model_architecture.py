from detection import Signal
from detection.evidence_aggregator import EvidenceAggregator


def test_evidence_aggregator_preserves_unknown_url_and_separates_models():
    result = EvidenceAggregator().aggregate(
        risk_score=10,
        input_type="url",
        signals=[],
        details={"ml_score": 0.2},
        positive_allowlist=False,
    )
    assert result.verdict == "UNVERIFIED"
    assert result.risk_score == 10
    assert result.model_outputs["url_model"] == 0.2
    assert result.model_outputs["message_model"] is None
    assert result.model_outputs["category_model"] is None


def test_category_prediction_is_diagnostic_not_fraud_evidence():
    result = EvidenceAggregator().aggregate(
        risk_score=0,
        input_type="message",
        signals=[],
        details={"category_prediction": {"category": "upi_fraud", "score": 0.99}},
    )
    assert result.verdict == "SAFE"
    assert result.risk_score == 0
    assert "category alone is not evidence" in " ".join(result.uncertainty)


def test_verified_signal_is_reported_as_independent_evidence():
    signal = Signal(
        "known_bad",
        "verified_threat_intelligence",
        "verified",
        "Verified threat match",
        "test-feed",
        1.0,
        100,
    )
    result = EvidenceAggregator().aggregate(
        risk_score=100, input_type="url", signals=[signal], details={}
    )
    assert result.verdict == "SCAM"
    assert "verified_threat_intelligence" in result.evidence_groups


def test_shared_message_kb_features_are_sparse_and_versioned():
    from features.text_features import KnowledgeBaseTextFeatures

    transformer = KnowledgeBaseTextFeatures().fit(["Share your OTP and pay the fee"])
    matrix = transformer.transform(["Share your OTP and pay the fee"])
    assert matrix.shape[0] == 1
    assert matrix.shape[1] == len(transformer.get_feature_names_out())
    assert matrix.nnz > 0


def test_url_model_feature_schema_contains_kb_signals():
    from features.url_features import ML_FEATURES, extract_url_features

    values = extract_url_features("https://hdfc-login.example/verify")
    assert {
        "kb_brand_domain_match",
        "kb_verified_domain_match",
        "kb_brand_token_in_host",
        "kb_brand_lure_combination",
    }.issubset(ML_FEATURES)
    assert all(name in values for name in ML_FEATURES)


def test_message_aggregation_receives_embedded_url_and_brand_models():
    result = EvidenceAggregator().aggregate(
        risk_score=35,
        input_type="message",
        signals=[],
        details={
            "ml_score": 0.81,
            "embedded_specialist_outputs": [{"url_model_score": 0.72, "brand_model_score": 0.91}],
            "category_prediction": {
                "category": "banking_fraud",
                "score": 0.77,
                "score_is_calibrated": False,
            },
        },
    )
    assert result.model_outputs["message_model"] == 0.81
    assert result.model_outputs["url_model"] == 0.72
    assert result.model_outputs["brand_model"] == 0.91
    assert result.model_outputs["category_model"]["category"] == "banking_fraud"
    assert result.calibration_status["url_model"] == "uncalibrated_signal"
    assert result.calibration_status["category_model"] == "uncalibrated_signal"
