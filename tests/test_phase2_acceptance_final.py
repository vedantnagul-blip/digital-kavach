"""Tests for fail-closed final Phase 2 acceptance decision generation."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "phase2_acceptance", ROOT / "scripts/phase2_acceptance.py"
)
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


def test_missing_dataset_evidence_blocks_acceptance(tmp_path):
    input_dir = tmp_path / "input"
    (input_dir / "manifests").mkdir(parents=True)
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps({"technical_audit_status": "PASS"}), encoding="utf-8")
    register = tmp_path / "register.json"
    register.write_text(
        json.dumps({"schema_version": "1.0.0", "technical_audit_status": "PASS", "gates": []}),
        encoding="utf-8",
    )
    result = module.generate(input_dir, audit, register, tmp_path / "out", "test-commit")
    assert result["PHASE2_ACCEPTANCE_STATUS"] == "PHASE2_NOT_ACCEPTED"
    assert result["TECHNICAL_AUDIT_STATUS"] == "BLOCKED"
    assert (tmp_path / "out" / "acceptance_decision.json").is_file()
    assert result["phase3_training_authorized"] is False


def test_protected_test_confidentiality_block_keeps_acceptance_closed(tmp_path):
    input_dir = tmp_path / "input"
    (input_dir / "manifests").mkdir(parents=True)
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps({"technical_audit_status": "PASS"}), encoding="utf-8")
    register = tmp_path / "register.json"
    register.write_text(
        json.dumps({"schema_version": "1.0.0", "technical_audit_status": "PASS", "gates": []}),
        encoding="utf-8",
    )
    result = module.generate(input_dir, audit, register, tmp_path / "out", "test-commit")
    assert result["PHASE2_ACCEPTANCE_STATUS"] == "PHASE2_NOT_ACCEPTED"
    assert result["protected_test_confidentiality_status"] == "NOT_VERIFIED"
