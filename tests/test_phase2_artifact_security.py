"""Regression tests for sanitized Phase 2 artifact publication."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "phase2_artifact_security", ROOT / "scripts/phase2_artifact_security.py"
)
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


def test_current_workflow_uses_exact_sanitized_allowlist():
    workflow = (ROOT / ".github/workflows/phase2-uci-acquisition.yml").read_text(encoding="utf-8")
    report = module.audit(workflow, "test-commit")
    assert report["sanitized_artifact_allowlist_status"] == "PASS"
    assert report["protected_test_confidentiality_status"] == "BLOCKED"
    assert report["phase3_training_authorized"] is False


def test_broad_artifact_upload_is_rejected():
    workflow = """      - name: Preserve sanitized Phase 2 evidence only
        uses: actions/upload-artifact@v4
        with:
          path: |
            artifacts/phase2/
"""
    report = module.audit(workflow)
    assert report["sanitized_artifact_allowlist_status"] == "FAIL"


def test_raw_or_reconstructive_files_are_not_allowlisted():
    assert not any(
        "raw/" in path or "row_provenance" in path or "review_package" in path
        for path in module.EXPECTED_PATHS
    )


def test_public_deterministic_split_is_never_claimed_confidential():
    workflow = (ROOT / ".github/workflows/phase2-uci-acquisition.yml").read_text(encoding="utf-8")
    report = module.audit(workflow)
    assert report["protected_partition_reconstructable"] is True
    assert report["protected_test_confidentiality_status"] == "BLOCKED"
