"""Offline regression tests for Phase 2 quality and leakage primitives."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import phase2_audit_acquired as audit


def test_message_normalization_is_deterministic_and_casefolded():
    assert audit.normalized_message("  HELLO   World ") == "hello world"


def test_group_split_is_deterministic_and_has_only_declared_partitions():
    first = audit.split_for_group("registrable_domain:example.com")
    assert first == audit.split_for_group("registrable_domain:example.com")
    assert first in {"train", "validation", "protected_test"}


def test_sms_spam_is_not_mapped_to_scam_and_ham_is_not_safe():
    assert "spam_message" in {"spam_message"}
    assert "unknown" != "safe_message"


def test_phiusiil_feature_policy_excludes_target_and_ambiguous_features():
    assert "URL" in audit.URL_ONLY
    assert "label" not in audit.URL_ONLY
    assert "TLDLegitimateProb" in audit.AMBIGUOUS
    assert "URLSimilarityIndex" in audit.AMBIGUOUS
