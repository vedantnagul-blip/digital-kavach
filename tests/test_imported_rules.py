from detection.imported_rule_engine import match_imported_rules


def _rule(rule_id, family, kind, pattern, **extra):
    return {
        "id": rule_id,
        "family": family,
        "type": kind,
        "pattern": pattern,
        "flags": "i",
        "weight": 60,
        "description": "test rule",
        **extra,
    }


def test_imported_regex_matches_case_and_unicode_normalization():
    rules = [_rule("r_test_1", "fake_kyc", "regex", r"kyc\s*(?:will\s*)?expire")]
    hits = match_imported_rules("Your KYC will expire soon", rules)
    assert [hit["rule_id"] for hit in hits] == ["r_test_1"]


def test_imported_keyword_proximity_requires_both_indicators():
    rule = _rule(
        "r_test_2",
        "digital_arrest",
        "keyword_proximity",
        "case",
        secondaryPattern=r"money\s*laundering",
        proximityChars=80,
    )
    assert match_imported_rules("A case about money laundering", [rule])
    assert not match_imported_rules("A case about a parcel", [rule])


def test_challan_domain_rule_uses_allowlist_and_message_context():
    rule = _rule(
        "r_test_3",
        "fake_challan",
        "url_domain_rule",
        "challan_link_not_in_allowlist",
        allowlist=["echallan.gov.in", "parivahan.gov.in"],
    )
    assert match_imported_rules("E-challan due https://fake.example/pay", [rule])
    assert not match_imported_rules("E-challan due https://echallan.gov.in/pay", [rule])
    assert not match_imported_rules("Visit https://fake.example/pay", [rule])


def test_url_rule_sensitive_path_and_suspicious_tld():
    rules = [
        _rule("r_test_4", "phishing_link", "url_domain_rule", "any_link_with_login_or_pay_keyword"),
        _rule("r_test_5", "phishing_link", "url_domain_rule", "suspicious_tld_present"),
        _rule("r_test_6", "phishing_link", "url_domain_rule", "http_not_https_with_sensitive_word"),
    ]
    hits = match_imported_rules("Verify your account at http://login.example.xyz/verify", rules)
    assert {hit["rule_id"] for hit in hits} == {"r_test_4", "r_test_5", "r_test_6"}


def test_upi_collect_receive_rule_requires_collect_and_receive_context():
    rule = _rule("r_test_7", "upi_collect_trap", "upi_rule", "collect_intent_marked_as_receive")
    assert match_imported_rules("Approve UPI collect request to receive refund", [rule])
    assert not match_imported_rules("Your UPI payment was successful", [rule])


def test_upi_claimed_brand_and_payee_mismatch():
    rule = _rule("r_test_8", "qr_impersonation", "upi_rule", "claimed_name_mismatch")
    assert match_imported_rules(
        "HDFC refund: pay using upi://pay?pa=merchant%40ybl&pn=Local%20Shop", [rule]
    )
    assert not match_imported_rules("HDFC refund: upi://pay?pa=hdfc%40okhdfcbank&pn=HDFC", [rule])


def test_utr_structure_rule_requires_non_twelve_digit_reference():
    rule = _rule("r_test_9", "fake_payment_screenshot", "structure_rule", "utr_digits_not_12")
    assert match_imported_rules("UTR: 1234567890", [rule])
    assert not match_imported_rules("UTR: 123456789012", [rule])


def test_malformed_rule_does_not_crash_or_match():
    bad = _rule("bad", "test", "regex", "(")
    assert match_imported_rules("ordinary text", [bad]) == []


def test_oversized_text_is_not_processed():
    rule = _rule("r_test_10", "fake_kyc", "regex", "kyc")
    assert match_imported_rules("x" * 50001, [rule]) == []


def test_unseen_bank_revalidation_paraphrases_trigger_bounded_suspicion():
    from detection.scam_patterns import ScamPatternEngine

    engine = ScamPatternEngine({"patterns": [], "indicator_library": [], "imported_rules": []})
    variations = [
        "Dear customer, we noticed unusual activity on your debit card. Complete the security confirmation to keep your banking service active.",
        "Your banking access requires revalidation. Failure to complete the verification may result in temporary account restrictions.",
    ]
    for message in variations:
        signals, hits, _ = engine.analyse(message)
        assert any(hit["pattern_id"] == "behaviour_bank_revalidation_convergence" for hit in hits)
        signal = next(item for item in signals if item.id == "bank_revalidation_convergence")
        assert signal.weight == 38.0
        assert signal.severity == "moderate"


def test_legitimate_bank_notice_does_not_match_revalidation_convergence():
    from detection.scam_patterns import ScamPatternEngine

    engine = ScamPatternEngine({"patterns": [], "indicator_library": [], "imported_rules": []})
    message = "Your debit card payment was successful. Your monthly statement is ready in the official app. No action is required."
    signals, hits, _ = engine.analyse(message)
    assert not any(hit["pattern_id"] == "behaviour_bank_revalidation_convergence" for hit in hits)
    assert not any(item.id == "bank_revalidation_convergence" for item in signals)


def test_repository_import_contains_all_594_source_rules_and_valid_patterns():
    import re

    from features.text_features import load_kb

    kb = load_kb()
    rules = kb["imported_rules"]
    assert len(rules) == 594
    assert len({rule["id"] for rule in rules}) == 594
    assert kb["imported_rules_metadata"]["imported_rule_count"] == 594
    assert sum(rule["type"] == "regex" for rule in rules) == 572
    assert sum(rule["type"] == "keyword_proximity" for rule in rules) == 15
    assert sum(rule["type"] == "url_domain_rule" for rule in rules) == 4
    assert sum(rule["type"] == "upi_rule" for rule in rules) == 2
    assert sum(rule["type"] == "structure_rule" for rule in rules) == 1
    for rule in rules:
        if rule["type"] in {"regex", "keyword_proximity"}:
            flags = re.I if "i" in rule.get("flags", "") else 0
            re.compile(rule["pattern"], flags)


def test_imported_rule_weight_is_aggregated_once_and_capped():
    from detection.scam_patterns import ScamPatternEngine

    rules = [
        _rule("r_a", "fake_kyc", "regex", "kyc"),
        _rule("r_b", "fake_kyc", "regex", "expire"),
        _rule("r_c", "phishing_link", "regex", "verification"),
    ]
    engine = ScamPatternEngine({"patterns": [], "indicator_library": [], "imported_rules": rules})
    signals, hits, _ = engine.analyse("KYC verification will expire")
    imported = [signal for signal in signals if signal.id == "imported_rules_behaviour"]
    assert len(imported) == 1
    assert imported[0].weight <= 20.0
    assert len({hit["pattern_id"] for hit in hits}) == 3
