"""Offline regression tests for Phase 2 quality and leakage primitives."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import phase2_audit_acquired as audit  # noqa: E402


def test_message_normalization_is_deterministic_and_casefolded():
    assert audit.normalized_message("  HELLO   World ") == "hello world"


def test_group_split_is_deterministic_and_has_only_declared_partitions():
    first = audit.split_for_group("registrable_domain:example.com")
    assert first == audit.split_for_group("registrable_domain:example.com")
    assert first in {"train", "validation", "protected_test"}


def test_sms_label_mapping_never_promotes_ham_to_safe_or_spam_to_fraud():
    assert audit.map_sms_label("ham") == "unknown"
    assert audit.map_sms_label("spam") == "spam_message"


def test_phiusiil_label_mapping_preserves_publisher_semantics():
    assert audit.map_phiusiil_label("0") == "phishing_url"
    assert audit.map_phiusiil_label("1") == "benign_url_control_unverified"


def test_phiusiil_feature_policy_excludes_target_and_ambiguous_features():
    assert "URL" in audit.URL_ONLY
    assert "CharContinuationRate" in audit.URL_ONLY
    assert "label" not in audit.URL_ONLY
    assert "TLDLegitimateProb" in audit.AMBIGUOUS
    assert "URLSimilarityIndex" in audit.AMBIGUOUS
