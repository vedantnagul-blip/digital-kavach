"""Tests for deterministic, privacy-preserving SMS near-duplicate triage."""
import importlib.util
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location("phase2_sms_near_duplicate",ROOT/"scripts/phase2_sms_near_duplicate.py")
module=importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(module)

def test_near_duplicate_candidates_are_deterministic_and_content_free():
    rows=[("r1","Your bank account needs urgent KYC verification now"),("r2","Your bank account needs urgent KYC verification now!"),("r3","Lunch at college tomorrow")]
    first=module.candidate_pairs(rows,threshold=0.5)
    second=module.candidate_pairs(rows,threshold=0.5)
    assert first==second
    assert first
    assert all("message" not in str(item).lower() for item in first)
    assert all(item["review_status"]=="PENDING_HUMAN_ADJUDICATION" for item in first)
    assert all(item["left_split"] in {"train","validation","protected_test"} for item in first)
    assert all(item["right_split"] in {"train","validation","protected_test"} for item in first)
    assert all(item["cross_partition_candidate"] == (item["left_split"] != item["right_split"]) for item in first)

def test_candidate_cap_fails_closed():
    rows=[(f"r{i}","common repeated campaign message content") for i in range(8)]
    try: module.candidate_pairs(rows,threshold=0.0,max_pairs=2)
    except ValueError as exc: assert "candidate pair cap exceeded" in str(exc)
    else: raise AssertionError("candidate cap must fail closed")
