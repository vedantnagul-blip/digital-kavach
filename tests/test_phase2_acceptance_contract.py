"""Regression tests for Phase 2 technical acceptance-gate semantics."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import phase2_audit_acquired as audit


def test_group_disjoint_accepts_groups_confined_to_one_partition():
    audit.assert_group_disjoint({
        "message:a": {"train"},
        "message:b": {"validation"},
        "message:c": {"protected_test"},
    }, "sms")


def test_group_disjoint_rejects_cross_partition_leakage():
    try:
        audit.assert_group_disjoint({"domain:example.com": {"train", "protected_test"}}, "urls")
    except ValueError as exc:
        assert "cross split boundaries" in str(exc)
    else:
        raise AssertionError("cross-partition group leakage must fail the audit")


def test_sms_label_mapping_never_claims_fraud_or_safe_ground_truth():
    assert audit.map_sms_label("ham") == "unknown"
    assert audit.map_sms_label("spam") == "spam_message"


def test_phiusiil_label_mapping_keeps_benign_control_unverified():
    assert audit.map_phiusiil_label("0") == "phishing_url"
    assert audit.map_phiusiil_label("1") == "benign_url_control_unverified"
