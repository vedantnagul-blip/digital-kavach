#!/usr/bin/env python3
"""Audit the Phase 2 workflow's public artifact allowlist; never claims data confidentiality."""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

VERSION = "1.0.0"
EXPECTED_PATHS = {
    "artifacts/phase2/manifests/*.json",
    "artifacts/phase2/audit/phase2_quality_and_leakage_report.json",
    "artifacts/phase2/audit/sms_near_duplicate_candidates.json",
    "artifacts/phase2/sms_candidate_review.csv",
    "artifacts/phase2/governance_validation.json",
    "artifacts/phase2/phiusil/*.csv",
    "artifacts/phase2/phiusil/*.json",
    "artifacts/phase2/protected_test_security_report.json",
    "artifacts/phase2/final_technical_audit.json",
    "artifacts/phase2/final_governance_status.json",
    "artifacts/phase2/approval_evidence_validation.json",
    "artifacts/phase2/acceptance_decision.json",
    "artifacts/phase2/final_acceptance_report.md",
}
FORBIDDEN_TOKENS = (
    "artifacts/phase2/",
    "raw/",
    "row_provenance",
    "review_package",
    "split_manifest",
)


def extract_upload_paths(workflow: str) -> set[str]:
    match = re.search(
        r"- name: Preserve sanitized Phase 2 evidence only(?P<block>.*?)(?=\n      - name:|\Z)",
        workflow,
        re.DOTALL,
    )
    if not match:
        raise ValueError("sanitized evidence upload step is missing")
    block = match.group("block")
    path_match = re.search(r"(?m)^\s+path:\s*\|\s*\n(?P<paths>(?:\s{12,}.+\n?)+)", block)
    if not path_match:
        raise ValueError("artifact upload must use an explicit multiline path allowlist")
    return {line.strip() for line in path_match.group("paths").splitlines() if line.strip()}


def audit(
    workflow: str, commit: str = "UNAVAILABLE", source_head_commit: str = "UNAVAILABLE"
) -> dict:
    errors = []
    try:
        paths = extract_upload_paths(workflow)
    except ValueError as exc:
        paths = set()
        errors.append(str(exc))
    if paths != EXPECTED_PATHS:
        errors.append("artifact paths differ from the exact sanitized allowlist")
    if any(
        token in path
        for path in paths
        for token in ("raw/", "row_provenance", "review_package", "split_manifest")
    ):
        errors.append("restricted or reconstructive dataset content is included in the upload")
    safe_upload = not errors
    return {
        "schema_version": "1.0.0",
        "audit_script_version": VERSION,
        "repository_commit": commit,
        "source_head_commit": source_head_commit,
        "sanitized_artifact_allowlist_status": "PASS" if safe_upload else "FAIL",
        "configured_artifact_paths": sorted(paths),
        "validation_errors": errors,
        "protected_test_confidentiality_status": "BLOCKED",
        "protected_partition_reconstructable": True,
        "protected_partition_reason": (
            "The source corpora are publicly downloadable and the split seed/assignment algorithm "
            "is present in public repository code. Removing workflow artifacts cannot make this "
            "derived partition confidential."
        ),
        "historical_artifact_exposure": [
            {
                "workflow_run_id": 51984718885,
                "artifact_id": 17926037990,
                "artifact_name": "phase2-uci-acquisition-51984718885",
                "artifact_size_bytes": 32657496,
                "expires_at_utc": "2027-01-25T17:47:32Z",
                "contains_raw_snapshot_and_audit_tree": True,
                "unauthorized_download_access": "NOT_VERIFIED",
                "required_action": "Owner/security administrator must review artifact access and decide revocation/deletion; do not treat retention expiry as access control.",
            }
        ],
        "decision": "PUBLIC_ARTIFACT_UPLOAD_HARDENED_BUT_PROTECTED_TEST_CONFIDENTIALITY_NOT_ESTABLISHED",
        "limitations": [
            "This static check validates workflow upload paths, not GitHub's effective artifact ACLs.",
            "Historical artifact access/download logs were not available through this audit.",
            "A public-source deterministic split cannot serve as a confidential protected test set.",
            "A genuinely protected evaluation set requires separately authorized non-public data and a custodian-controlled environment.",
        ],
        "phase3_training_authorized": False,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workflow", type=Path, default=Path(".github/workflows/phase2-uci-acquisition.yml")
    )
    parser.add_argument(
        "--output", type=Path, default=Path("artifacts/phase2/protected_test_security_report.json")
    )
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", "UNAVAILABLE"))
    parser.add_argument(
        "--source-head-commit", default=os.environ.get("PHASE2_SOURCE_HEAD_SHA", "UNAVAILABLE")
    )
    args = parser.parse_args(argv)
    result = audit(args.workflow.read_text(encoding="utf-8"), args.commit, args.source_head_commit)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["sanitized_artifact_allowlist_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
