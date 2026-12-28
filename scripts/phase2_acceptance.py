#!/usr/bin/env python3
"""Generate fail-closed Phase 2 technical, approval and acceptance evidence."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOVERNANCE_PATH = ROOT / "scripts" / "phase2_governance.py"


def _load_governance():
    spec = importlib.util.spec_from_file_location("phase2_governance", GOVERNANCE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read(path: Path, errors: list[str]):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"cannot read {path.relative_to(ROOT)}: {exc}")
        return None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate(
    input_dir: Path,
    audit_report_path: Path,
    register_path: Path,
    output_dir: Path,
    commit: str,
    source_head_commit: str = "UNAVAILABLE",
) -> dict:
    errors, blockers = [], []
    if not commit or commit == "UNAVAILABLE":
        blockers.append("current repository commit identity is unavailable")
    audit = _read(audit_report_path, errors)
    register = _read(register_path, errors)
    manifests = {}
    for path in sorted((input_dir / "manifests").glob("*.json")):
        item = _read(path, errors)
        if item and item.get("source_id"):
            if item["source_id"] in manifests:
                errors.append(f"duplicate dataset manifest: {item['source_id']}")
            manifests[item["source_id"]] = item
    expected = {"uci_sms_spam_228", "phiusiil_uci_967"}
    if set(manifests) != expected:
        blockers.append(f"expected dataset manifests {sorted(expected)}; found {sorted(manifests)}")
    verified_snapshots = {}
    for dataset_id, manifest in manifests.items():
        raw = input_dir / manifest["raw_snapshot"]["relative_path"]
        if not raw.is_file():
            blockers.append(f"{dataset_id}: raw snapshot is unavailable")
            continue
        observed = _sha256(raw)
        expected_sha = manifest["raw_snapshot"].get("sha256")
        if observed != expected_sha:
            errors.append(f"{dataset_id}: raw snapshot SHA-256 mismatch")
        if raw.stat().st_size != manifest["raw_snapshot"].get("bytes"):
            errors.append(f"{dataset_id}: raw snapshot byte count mismatch")
        verified_snapshots[dataset_id] = {"sha256": observed, "bytes": raw.stat().st_size}

    required = {
        "sms_candidates": input_dir / "audit" / "sms_near_duplicate_candidates.json",
        "sms_candidate_csv": input_dir / "sms_candidate_review.csv",
        "phiusiil_inventory": input_dir / "phiusil" / "feature_inventory.json",
        "phiusiil_inventory_csv": input_dir / "phiusil" / "feature_inventory.csv",
        "protected_test_security": input_dir / "protected_test_security_report.json",
    }
    for name, path in required.items():
        if not path.is_file():
            blockers.append(f"required evidence missing: {name}")
    sms = (
        _read(required["sms_candidates"], errors) if required["sms_candidates"].is_file() else None
    )
    features = (
        _read(required["phiusiil_inventory"], errors)
        if required["phiusiil_inventory"].is_file()
        else None
    )
    security = (
        _read(required["protected_test_security"], errors)
        if required["protected_test_security"].is_file()
        else None
    )

    if (
        sms
        and "uci_sms_spam_228" in verified_snapshots
        and sms.get("raw_snapshot_sha256") != verified_snapshots["uci_sms_spam_228"]["sha256"]
    ):
        errors.append("SMS candidate report is bound to a different source snapshot")
    if features:
        if features.get("source_column_count") != 56:
            errors.append("PhiUSIIL inventory does not account for exactly 56 source columns")
        if features.get("source_snapshot_sha256") != verified_snapshots.get(
            "phiusiil_uci_967", {}
        ).get("sha256"):
            errors.append("PhiUSIIL feature inventory is bound to a different source snapshot")
        if (
            features.get("production_enabled") is not False
            or features.get("production_url_only_allowlist") != []
        ):
            errors.append("PhiUSIIL production feature allowlist must remain empty and disabled")
    if audit and audit.get("technical_audit_status") != "PASS":
        errors.append("acquisition quality/leakage audit did not report PASS")
    if security and security.get("sanitized_artifact_allowlist_status") != "PASS":
        errors.append("sanitized artifact publication policy did not pass")

    technical_status = (
        "FAIL"
        if errors
        else "BLOCKED"
        if blockers
        or not security
        or security.get("protected_test_confidentiality_status") != "PASS"
        else "PASS"
    )
    governance = _load_governance()
    if not isinstance(register, dict):
        register = {
            "schema_version": "1.0.0",
            "technical_audit_status": technical_status,
            "gates": [],
        }
    register_for_validation = dict(register)
    register_for_validation["technical_audit_status"] = technical_status
    try:
        governance_result = governance.validate(register_for_validation, ROOT)
    except Exception as exc:
        governance_result = {
            "governance_validation": "FAIL",
            "phase2_acceptance_status": "PHASE2_NOT_ACCEPTED",
            "validation_errors": [str(exc)],
            "outstanding_gates": [],
            "phase3_training_authorized": False,
        }
    gate_results = []
    for gate in register.get("gates", []) if isinstance(register, dict) else []:
        gate_results.append(
            {
                "gate_id": gate.get("gate_id"),
                "status": gate.get("status"),
                "approval_evidence_present": bool(gate.get("evidence")),
                "approval_record_present": bool(gate.get("approval_record")),
                "decision": "PENDING_OR_REJECTED"
                if gate.get("status") != "PASS"
                else "REQUIRES_VALIDATOR_VERIFICATION",
            }
        )
    all_gates_pass = len(gate_results) == 5 and all(x["status"] == "PASS" for x in gate_results)
    accepted = (
        technical_status == "PASS"
        and all_gates_pass
        and governance_result.get("phase2_acceptance_status") == "PHASE2_ACCEPTED"
    )
    decision = {
        "schema_version": "1.0.0",
        "repository_commit": commit,
        "source_head_commit": source_head_commit,
        "dataset_snapshot_sha256": {k: v["sha256"] for k, v in verified_snapshots.items()},
        "TECHNICAL_AUDIT_STATUS": technical_status,
        "PHASE2_ACCEPTANCE_STATUS": "PHASE2_ACCEPTED" if accepted else "PHASE2_NOT_ACCEPTED",
        "approval_gates": gate_results,
        "technical_errors": errors,
        "technical_blockers": blockers,
        "protected_test_confidentiality_status": security.get(
            "protected_test_confidentiality_status"
        )
        if security
        else "NOT_VERIFIED",
        "phase3_training_authorized": False,
        "training_performed": False,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "final_technical_audit.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "repository_commit": commit,
                "source_head_commit": source_head_commit,
                "technical_audit_status": technical_status,
                "verified_dataset_snapshots": verified_snapshots,
                "errors": errors,
                "blockers": blockers,
                "protected_test_confidentiality_status": decision[
                    "protected_test_confidentiality_status"
                ],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    (output_dir / "final_governance_status.json").write_text(
        json.dumps(governance_result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "approval_evidence_validation.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "repository_commit": commit,
                "source_head_commit": source_head_commit,
                "gates": gate_results,
                "governance_validation_errors": governance_result.get("validation_errors", []),
                "status": "PASS"
                if all_gates_pass and not governance_result.get("validation_errors")
                else "PENDING_OR_FAIL",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    (output_dir / "acceptance_decision.json").write_text(
        json.dumps(decision, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    report = [
        "# Phase 2 final acceptance report",
        "",
        f"- Repository verification ref: `{commit}`",
        f"- Source branch head: `{source_head_commit}`",
        f"- Technical audit: **{technical_status}**",
        f"- Phase 2 acceptance: **{decision['PHASE2_ACCEPTANCE_STATUS']}**",
        f"- Protected-test confidentiality: **{decision['protected_test_confidentiality_status']}**",
        "- Phase 3 training: **NOT AUTHORIZED / NOT PERFORMED**",
        "",
        "## Technical errors",
        *([f"- {x}" for x in errors] or ["- None"]),
        "",
        "## Technical blockers",
        *([f"- {x}" for x in blockers] or ["- None"]),
        "",
        "## Governance gates",
    ]
    report.extend(f"- {x['gate_id']}: {x['status']}" for x in gate_results)
    report += [
        "",
        "This report is generated from the current acquired snapshots. Pending approvals are not inferred from CI.",
    ]
    (output_dir / "final_acceptance_report.md").write_text(
        "\n".join(report) + "\n", encoding="utf-8"
    )
    return decision


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("artifacts/phase2"))
    parser.add_argument(
        "--audit-report",
        type=Path,
        default=Path("artifacts/phase2/audit/phase2_quality_and_leakage_report.json"),
    )
    parser.add_argument(
        "--register", type=Path, default=Path("docs/PHASE_2/governance_status.json")
    )
    parser.add_argument("--output", type=Path, default=Path("artifacts/phase2"))
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", "UNAVAILABLE"))
    parser.add_argument(
        "--source-head-commit", default=os.environ.get("PHASE2_SOURCE_HEAD_SHA", "UNAVAILABLE")
    )
    args = parser.parse_args(argv)
    result = generate(
        args.input,
        args.audit_report,
        args.register,
        args.output,
        args.commit,
        args.source_head_commit,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["TECHNICAL_AUDIT_STATUS"] == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
