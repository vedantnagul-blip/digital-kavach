"""Fail-closed tests for the Phase 2 governance acceptance validator."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "phase2_governance", ROOT / "scripts/phase2_governance.py"
)
governance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(governance)


def baseline():
    return {
        "schema_version": "1.0.0",
        "technical_audit_status": "PASS",
        "gates": [
            {"gate_id": g, "status": s, "blockers": ["External evidence not supplied"]}
            for g, s in [
                ("independent_human_review", "PENDING_EXTERNAL_REVIEW"),
                ("legal_terms_approval", "PENDING_LEGAL_APPROVAL"),
                ("sms_campaign_leakage_review", "PENDING_EXTERNAL_REVIEW"),
                ("phiusiil_url_only_feature_approval", "PENDING_EXTERNAL_REVIEW"),
                ("protected_test_custodian_access", "PENDING_OWNER_AUTHORIZATION"),
            ]
        ],
    }


def test_register_requires_exactly_five_unique_gates(tmp_path):
    path = tmp_path / "register.json"
    path.write_text(json.dumps(baseline()), encoding="utf-8")
    assert len(governance.load_register(path)["gates"]) == 5
    data = baseline()
    data["gates"].append(data["gates"][0])
    path.write_text(json.dumps(data), encoding="utf-8")
    try:
        governance.load_register(path)
    except ValueError as exc:
        assert "unique gate_id" in str(exc)
    else:
        raise AssertionError("duplicate gate IDs must fail")


def test_pending_external_gates_never_become_accepted():
    result = governance.validate(baseline())
    assert result["phase2_acceptance_status"] == "PHASE2_NOT_ACCEPTED"
    assert result["phase3_training_authorized"] is False
    assert len(result["outstanding_gates"]) == 5


def test_pass_without_approval_evidence_is_rejected(tmp_path):
    data = baseline()
    data["gates"][0]["status"] = "PASS"
    result = governance.validate(data, tmp_path)
    assert result["phase2_acceptance_status"] == "PHASE2_NOT_ACCEPTED"
    assert any("PASS requires" in e for e in result["validation_errors"])


def test_independent_review_requires_distinct_reviewers_and_adjudication(tmp_path):
    import hashlib

    evidence = tmp_path / "signed.json"
    evidence.write_text("{}", encoding="utf-8")
    data = baseline()
    gate = data["gates"][0]
    gate.update(
        status="PASS",
        evidence=[{"path": "signed.json", "sha256": hashlib.sha256(b"{}").hexdigest()}],
        approved_by="owner",
        approved_at_utc="2026-12-26T12:00:00Z",
        approval_record="signed.json",
        reviewers=[{"reviewer_id": "same"}, {"reviewer_id": "same"}],
        adjudication_record="signed.json",
    )
    result = governance.validate(data, tmp_path)
    assert any(
        "distinct non-placeholder reviewer identities" in e for e in result["validation_errors"]
    )


def test_evidence_path_cannot_escape_repository(tmp_path):
    import hashlib

    data = baseline()
    gate = data["gates"][0]
    gate.update(
        status="PASS",
        evidence=[{"path": "../outside.json", "sha256": hashlib.sha256(b"{}").hexdigest()}],
        approved_by="reviewer",
        approved_at_utc="2026-12-26T12:00:00Z",
        approval_record="outside.json",
        reviewers=[{"reviewer_id": "r1"}, {"reviewer_id": "r2"}],
        adjudication_record="signed",
    )
    result = governance.validate(data, tmp_path)
    assert any("escapes repository root" in e for e in result["validation_errors"])


def test_protected_test_requires_custodian_and_access_approval(tmp_path):
    data = baseline()
    gate = data["gates"][-1]
    gate.update(
        status="PASS",
        evidence=[{"path": "missing.json", "sha256": "a" * 64}],
        approved_by="owner",
        approved_at_utc="2026-12-26T12:00:00Z",
        approval_record="missing.json",
    )
    result = governance.validate(data, tmp_path)
    assert any("appointed custodian" in e for e in result["validation_errors"])


def test_feature_inventory_is_complete_and_production_allowlist_stays_empty(tmp_path):
    import csv

    candidate = [
        "URL",
        "URLLength",
        "Domain",
        "DomainLength",
        "IsDomainIP",
        "TLD",
        "TLDLength",
        "NoOfSubDomain",
        "HasObfuscation",
        "NoOfObfuscatedChar",
        "ObfuscationRatio",
        "NoOfLettersInURL",
        "LetterRatioInURL",
        "CharContinuationRate",
        "NoOfDegitsInURL",
        "DegitRatioInURL",
        "NoOfEqualsInURL",
        "NoOfQMarkInURL",
        "NoOfAmpersandInURL",
        "NoOfOtherSpecialCharsInURL",
        "SpacialCharRatioInURL",
        "IsHTTPS",
    ]
    ambiguous = ["URLSimilarityIndex", "TLDLegitimateProb", "URLCharProb"]
    excluded = ["FILENAME", "label"]
    page = [f"page_feature_{i}" for i in range(29)]
    audit = {
        "datasets": {
            "phiusiil_uci_967": {
                "feature_inventory": {
                    "url_lexical_or_host_features": candidate,
                    "ambiguous_engineered_or_population_features": ambiguous,
                    "excluded_identifier_and_target": excluded,
                    "page_or_html_derived_or_not_proven_url_only": page,
                }
            }
        }
    }
    audit_path = tmp_path / "audit.json"
    audit_path.write_text(json.dumps(audit), encoding="utf-8")
    out = tmp_path / "out"
    assert governance.export_feature_inventory(audit_path, out) == 56
    with (out / "feature_inventory.csv").open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 56
    allowlist = json.loads((out / "url_only_feature_allowlist.json").read_text(encoding="utf-8"))
    assert allowlist["production_enabled"] is False
    assert allowlist["approved_features"] == []
    assert set(allowlist["candidate_url_only_features"]) == set(candidate)


def test_phiusiil_feature_contract_rejects_everything_until_enabled():
    allowlist = {"production_enabled": False, "approved_features": []}
    try:
        governance.validate_feature_columns(["URL"], allowlist)
    except ValueError as exc:
        assert "disabled" in str(exc)
    else:
        raise AssertionError("default URL-only allowlist must reject all feature use")


def test_phiusiil_feature_contract_rejects_unapproved_columns():
    allowlist = {
        "production_enabled": True,
        "approved_features": ["URL"],
        "reviewer_approval": "signed-review",
        "source_snapshot_sha256": "a" * 64,
    }
    try:
        governance.validate_feature_columns(["URL", "URLTitleMatchScore"], allowlist)
    except ValueError as exc:
        assert "unapproved feature columns" in str(exc)
    else:
        raise AssertionError("unapproved webpage feature must fail")


def test_phiusiil_feature_contract_requires_snapshot_bound_human_approval():
    allowlist = {
        "production_enabled": True,
        "approved_features": ["URL"],
        "reviewer_approval": None,
        "source_snapshot_sha256": None,
    }
    try:
        governance.validate_feature_columns(["URL"], allowlist)
    except ValueError as exc:
        assert "lacks independent approval" in str(exc)
    else:
        raise AssertionError("allowlist without approval provenance must fail")


def test_approval_evidence_hash_is_verified_not_just_well_formed(tmp_path):
    evidence = tmp_path / "approval.json"
    evidence.write_text('{"approved":true}', encoding="utf-8")
    data = baseline()
    gate = data["gates"][0]
    gate.update(
        status="PASS",
        evidence=[{"path": "approval.json", "sha256": "a" * 64}],
        approved_by="owner",
        approved_at_utc="2026-12-26T12:00:00Z",
        approval_record="approval.json",
        reviewers=[
            {"reviewer_id": "r1", "decision": "ACCEPT", "reviewed_at_utc": "2026-12-26T10:00:00Z"},
            {"reviewer_id": "r2", "decision": "ACCEPT", "reviewed_at_utc": "2026-12-26T10:01:00Z"},
        ],
        adjudication_record="approval.json",
    )
    result = governance.validate(data, tmp_path)
    assert any("evidence SHA-256 mismatch" in e for e in result["validation_errors"])


def test_legal_pass_requires_each_intended_use_scope_to_be_decided(tmp_path):
    import hashlib

    evidence = tmp_path / "legal.json"
    evidence.write_text("{}", encoding="utf-8")
    data = baseline()
    gate = data["gates"][1]
    gate.update(
        status="PASS",
        evidence=[{"path": "legal.json", "sha256": hashlib.sha256(b"{}").hexdigest()}],
        approved_by="authorized-legal-reviewer",
        approved_at_utc="2026-12-26T12:00:00Z",
        approval_record="legal.json",
    )
    result = governance.validate(data, tmp_path)
    assert any(
        "explicit decisions for every intended-use scope" in e for e in result["validation_errors"]
    )


def test_acceptance_requires_verified_technical_audit():
    data = baseline()
    data["technical_audit_status"] = "NOT_VERIFIED"
    result = governance.validate(data)
    assert result["phase2_acceptance_status"] == "PHASE2_NOT_ACCEPTED"
    assert result["governance_validation"] == "PASS"
    assert result["phase2_acceptance_status"] == "PHASE2_NOT_ACCEPTED"


def test_placeholder_approver_is_rejected_even_with_hashed_evidence(tmp_path):
    import hashlib

    evidence = tmp_path / "approval.json"
    evidence.write_text('{"approval":"placeholder"}', encoding="utf-8")
    data = baseline()
    gate = data["gates"][0]
    gate.update(
        status="PASS",
        evidence=[
            {"path": "approval.json", "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest()}
        ],
        approved_by="owner",
        approved_at_utc="2026-12-26T12:00:00Z",
        approval_record="approval.json",
        reviewers=[{"reviewer_id": "r1"}, {"reviewer_id": "r2"}],
        adjudication_record="approval.json",
    )
    result = governance.validate(data, tmp_path)
    assert any(
        "non-placeholder identified authorized approver" in error
        for error in result["validation_errors"]
    )


def test_independent_review_requires_qualification_and_independence_attestation(tmp_path):
    import hashlib

    evidence = tmp_path / "approval.json"
    evidence.write_text('{"approval":"sample"}', encoding="utf-8")
    data = baseline()
    gate = data["gates"][0]
    gate.update(
        status="PASS",
        evidence=[
            {"path": "approval.json", "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest()}
        ],
        approved_by="project-owner",
        approved_at_utc="2026-12-26T12:00:00Z",
        approval_record="approval.json",
        reviewers=[
            {
                "reviewer_id": "reviewer-one",
                "decision": "ACCEPT",
                "reviewed_at_utc": "2026-12-26T10:00:00Z",
            },
            {
                "reviewer_id": "reviewer-two",
                "decision": "ACCEPT",
                "reviewed_at_utc": "2026-12-26T10:01:00Z",
            },
        ],
        adjudication_record="approval.json",
    )
    result = governance.validate(data, tmp_path)
    assert any(
        "qualification, independence attestation" in error for error in result["validation_errors"]
    )


def test_feature_contract_rejects_wrong_feature_order():
    allowlist = {
        "production_enabled": True,
        "approved_features": ["URL", "URLLength"],
        "reviewer_approval": "independent-review",
        "source_snapshot_sha256": "a" * 64,
    }
    try:
        governance.validate_feature_columns(["URLLength", "URL"], allowlist)
    except ValueError as exc:
        assert "exactly match" in str(exc)
    else:
        raise AssertionError("training/inference feature order mismatch must fail")


def test_feature_contract_rejects_target_and_identifier_columns():
    allowlist = {
        "production_enabled": True,
        "approved_features": ["URL", "label"],
        "reviewer_approval": "independent-review",
        "source_snapshot_sha256": "a" * 64,
    }
    try:
        governance.validate_feature_columns(["URL", "label"], allowlist)
    except ValueError as exc:
        assert "prohibited" in str(exc)
    else:
        raise AssertionError("target columns must never enter model features")
