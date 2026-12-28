"""Tests for deterministic, privacy-preserving SMS near-duplicate triage."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "phase2_sms_near_duplicate", ROOT / "scripts/phase2_sms_near_duplicate.py"
)
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


def test_near_duplicate_candidates_are_deterministic_and_content_free():
    rows = [
        ("r1", "Your bank account needs urgent KYC verification now"),
        ("r2", "Your bank account needs urgent KYC verification now!"),
        ("r3", "Lunch at college tomorrow"),
    ]
    first = module.candidate_pairs(rows, threshold=0.5)
    second = module.candidate_pairs(rows, threshold=0.5)
    assert first == second
    assert first
    assert all("message" not in str(item).lower() for item in first)
    assert all(item["review_status"] == "PENDING_HUMAN_ADJUDICATION" for item in first)
    assert all(item["left_split"] in {"train", "validation", "protected_test"} for item in first)
    assert all(item["right_split"] in {"train", "validation", "protected_test"} for item in first)
    assert all(
        item["cross_partition_candidate"] == (item["left_split"] != item["right_split"])
        for item in first
    )


def test_candidate_cap_fails_closed():
    rows = [(f"r{i}", "common repeated campaign message content") for i in range(8)]
    try:
        module.candidate_pairs(rows, threshold=0.0, max_pairs=2)
    except ValueError as exc:
        assert "candidate pair cap exceeded" in str(exc)
    else:
        raise AssertionError("candidate cap must fail closed")


def test_url_and_phone_variants_normalize_to_placeholders():
    left = module.normalize("Verify at https://bank.example/login or call +91 98765 43210")
    right = module.normalize("Verify at http://lookalike.example/secure or call 919876543210")
    assert left == right


def test_candidate_input_validation_rejects_malformed_and_empty_records():
    for rows in ([("r1",)], [("r1", "")], [("r1", None)], [("r1", "message"), ("r1", "other")]):
        try:
            module.candidate_pairs(list(rows))
        except (ValueError, TypeError):
            pass
        else:
            raise AssertionError(f"malformed rows must be rejected: {rows!r}")


def test_oversized_message_and_invalid_threshold_fail_closed():
    try:
        module.candidate_pairs([("r1", "x" * (module.MAX_MESSAGE_CHARS + 1))])
    except ValueError as exc:
        assert "exceeds" in str(exc)
    else:
        raise AssertionError("oversized SMS must be rejected")
    for threshold in (-0.1, 1.1, float("nan")):
        try:
            module.candidate_pairs([("r1", "valid message")], threshold=threshold)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid threshold must be rejected")
