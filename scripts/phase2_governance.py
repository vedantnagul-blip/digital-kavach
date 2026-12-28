#!/usr/bin/env python3
"""Fail-closed Phase 2 governance register and acceptance validator."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTER = ROOT / "docs" / "PHASE_2" / "governance_status.json"
ALLOWED = {
    "PASS",
    "FAIL",
    "PENDING_EXTERNAL_REVIEW",
    "PENDING_LEGAL_APPROVAL",
    "PENDING_OWNER_AUTHORIZATION",
    "BLOCKED_TECHNICAL",
    "NOT_STARTED",
}
REQUIRED_GATES = {
    "independent_human_review",
    "legal_terms_approval",
    "sms_campaign_leakage_review",
    "phiusiil_url_only_feature_approval",
    "protected_test_custodian_access",
}
PLACEHOLDER_IDENTITIES = {
    "",
    "unknown",
    "tbd",
    "todo",
    "pending",
    "n/a",
    "na",
    "none",
    "null",
    "test",
    "reviewer",
    "approver",
    "owner",
    "authorized-legal-reviewer",
    "your name",
    "full name",
    "name",
}
SHA256_RE = __import__("re").compile(r"^[a-f0-9]{64}$", __import__("re").I)


def _real_identity(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value.strip()) >= 3
        and value.strip().casefold() not in PLACEHOLDER_IDENTITIES
    )


def load_register(path: Path = REGISTER) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schema_version") != "1.0.0":
        raise ValueError("governance register must have schema_version 1.0.0")
    gates = payload.get("gates")
    if not isinstance(gates, list):
        raise ValueError("governance register gates must be a list")
    ids = [g.get("gate_id") for g in gates if isinstance(g, dict)]
    if len(ids) != len(gates) or len(ids) != len(set(ids)):
        raise ValueError("every gate must be an object with a unique gate_id")
    if set(ids) != REQUIRED_GATES:
        raise ValueError("register must contain exactly the five mandatory Phase 2 gates")
    return payload


def _approval_errors(gate: dict, root: Path) -> list[str]:
    errors = []
    evidence = gate.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        return ["PASS requires at least one evidence reference"]
    evidence_paths = set()
    for item in evidence:
        if not isinstance(item, dict) or not item.get("path"):
            errors.append("each evidence item must contain a repository-relative path")
            continue
        relative = Path(item["path"])
        candidate = (root / relative).resolve()
        if relative.is_absolute() or root.resolve() not in candidate.parents:
            errors.append("evidence path escapes repository root")
            continue
        evidence_paths.add(relative.as_posix())
        if not candidate.is_file():
            errors.append(f"evidence file does not exist: {item['path']}")
            continue
        expected = item.get("sha256")
        if not isinstance(expected, str) or len(expected) != 64:
            errors.append(f"evidence item lacks a SHA-256 digest: {item['path']}")
        elif hashlib.sha256(candidate.read_bytes()).hexdigest() != expected:
            errors.append(f"evidence SHA-256 mismatch: {item['path']}")

    def require_record(field: str) -> None:
        value = gate.get(field)
        if not isinstance(value, str) or not value:
            errors.append(f"PASS requires {field}")
            return
        relative = Path(value)
        candidate = (root / relative).resolve()
        if (
            relative.is_absolute()
            or root.resolve() not in candidate.parents
            or not candidate.is_file()
        ):
            errors.append(f"{field} must reference an existing repository-contained evidence file")
        elif relative.as_posix() not in evidence_paths:
            errors.append(f"{field} must also appear in the hashed evidence list")

    if not _real_identity(gate.get("approved_by")):
        errors.append("PASS requires a non-placeholder identified authorized approver")
    if not gate.get("approved_at_utc"):
        errors.append("PASS requires an approval timestamp")
    else:
        try:
            datetime.fromisoformat(gate["approved_at_utc"].replace("Z", "+00:00"))
        except (TypeError, ValueError):
            errors.append("approved_at_utc must be ISO-8601")
    require_record("approval_record")

    if gate.get("gate_id") == "independent_human_review":
        reviewers = gate.get("reviewers", [])
        ids = [r.get("reviewer_id") for r in reviewers if isinstance(r, dict)]
        if len(ids) < 2 or len(set(ids)) != len(ids) or any(not _real_identity(x) for x in ids):
            errors.append(
                "independent review PASS requires two distinct non-placeholder reviewer identities"
            )
        if any(
            not r.get("decision")
            or not r.get("reviewed_at_utc")
            or not _real_identity(r.get("qualification"))
            or r.get("independent") is not True
            for r in reviewers
            if isinstance(r, dict)
        ):
            errors.append(
                "each independent reviewer must provide qualification, independence attestation, decision and UTC review timestamp"
            )
        if gate.get("approved_by") in ids or gate.get("prepared_by") in ids:
            errors.append(
                "reviewer identity cannot be reused as approver or review-package preparer"
            )
        require_record("adjudication_record")

    if gate.get("gate_id") == "legal_terms_approval":
        required_scopes = {
            "download_retain",
            "local_training",
            "derived_models",
            "redistribution",
            "commercial_use",
            "retention",
        }
        decisions = gate.get("scope_decisions")
        if not isinstance(decisions, dict) or not required_scopes.issubset(decisions):
            errors.append("legal PASS requires explicit decisions for every intended-use scope")
        elif any(
            not isinstance(decisions[key], dict)
            or decisions[key].get("decision") not in {"approved", "denied", "conditional"}
            or not decisions[key].get("rationale")
            for key in required_scopes
        ):
            errors.append("legal scope decisions must be explicit and include a rationale")

    if gate.get("gate_id") == "sms_campaign_leakage_review":
        if (
            not _real_identity(gate.get("independent_reviewer_id"))
            or not _real_identity(gate.get("independent_reviewer_qualification"))
            or gate.get("review_decision")
            not in {"ACCEPT_WITH_LIMITATIONS", "REJECT_DATASET", "REMEDIATE_AND_REAUDIT"}
        ):
            errors.append(
                "SMS leakage PASS requires an independent reviewer and explicit disposition"
            )
        if gate.get("residual_limitations_acknowledged") is not True:
            errors.append(
                "SMS leakage PASS requires explicit acknowledgement of source limitations"
            )

    if gate.get("gate_id") == "phiusiil_url_only_feature_approval":
        if gate.get("review_decision") not in {"APPROVE_SUBSET", "REJECT_DATASET"}:
            errors.append("PhiUSIIL PASS requires APPROVE_SUBSET or REJECT_DATASET")
        if (
            not _real_identity(gate.get("independent_reviewer_id"))
            or not _real_identity(gate.get("independent_reviewer_qualification"))
            or not isinstance(gate.get("source_snapshot_sha256"), str)
            or not SHA256_RE.fullmatch(gate.get("source_snapshot_sha256", ""))
        ):
            errors.append(
                "PhiUSIIL approval must bind a qualified independent reviewer and valid immutable source SHA-256"
            )
        if gate.get("review_decision") == "APPROVE_SUBSET" and not gate.get("approved_features"):
            errors.append("APPROVE_SUBSET requires a non-empty explicit feature list")
        if gate.get("review_decision") == "REJECT_DATASET" and gate.get("approved_features"):
            errors.append("REJECT_DATASET must not approve features")

    if gate.get("gate_id") == "protected_test_custodian_access":
        if not _real_identity(gate.get("custodian_id")) or not _real_identity(
            gate.get("custodian_qualification")
        ):
            errors.append("protected-test PASS requires a named, qualified appointed custodian")
        require_record("access_policy_approval")
    return errors


def validate(payload: dict, root: Path = ROOT) -> dict:
    errors, blockers = [], []
    for gate in payload["gates"]:
        status, gate_id = gate.get("status"), gate["gate_id"]
        if status not in ALLOWED:
            errors.append(f"{gate_id}: unsupported status {status!r}")
        elif status == "PASS":
            errors.extend(f"{gate_id}: {e}" for e in _approval_errors(gate, root))
        else:
            blockers.append(
                {
                    "gate_id": gate_id,
                    "status": status,
                    "blockers": gate.get("blockers", ["No approved evidence recorded"]),
                }
            )
    technical_status = payload.get("technical_audit_status", "NOT_VERIFIED")
    accepted = not errors and not blockers and technical_status == "PASS"
    return {
        "schema_version": "1.0.0",
        "technical_audit_status": technical_status,
        "phase2_acceptance_status": "PHASE2_ACCEPTED" if accepted else "PHASE2_NOT_ACCEPTED",
        "governance_validation": "PASS" if not errors else "FAIL",
        "validation_errors": errors,
        "outstanding_gates": blockers,
        "phase3_training_authorized": False,
    }


def validate_feature_columns(requested: list[str], allowlist: dict) -> None:
    """Fail closed unless the exact ordered feature schema has explicit independent approval."""
    if not isinstance(requested, list) or any(
        not isinstance(name, str) or not name for name in requested
    ):
        raise TypeError("requested features must be a list of non-empty strings")
    if not isinstance(allowlist, dict):
        raise TypeError("feature allowlist must be an object")
    if allowlist.get("production_enabled") is not True:
        raise ValueError(
            "PhiUSIIL URL-only feature pipeline is disabled pending independent approval"
        )
    approved = allowlist.get("approved_features")
    if not isinstance(approved, list) or not approved:
        raise ValueError("approved_features must be a non-empty reviewed allowlist")
    if len(requested) != len(set(requested)):
        raise ValueError("duplicate feature names are not permitted")
    forbidden = sorted(set(requested) & {"FILENAME", "label"})
    if forbidden:
        raise ValueError(f"identifier/target columns are prohibited: {forbidden}")
    unexpected = sorted(set(requested) - set(approved))
    if unexpected:
        raise ValueError(f"unapproved feature columns: {unexpected}")
    if requested != approved:
        raise ValueError(
            "requested feature names and order must exactly match the approved training schema"
        )
    if not allowlist.get("reviewer_approval") or not allowlist.get("source_snapshot_sha256"):
        raise ValueError("feature allowlist lacks independent approval or source snapshot binding")


def export_feature_inventory(audit_report: Path, out_dir: Path) -> int:
    report = json.loads(audit_report.read_text(encoding="utf-8"))
    feature = report["datasets"]["phiusiil_uci_967"]["feature_inventory"]
    candidates = set(feature["url_lexical_or_host_features"])
    ambiguous = set(feature["ambiguous_engineered_or_population_features"])
    excluded = set(feature["excluded_identifier_and_target"])
    page = set(feature["page_or_html_derived_or_not_proven_url_only"])
    columns = sorted(candidates | ambiguous | excluded | page)
    if len(columns) != 56:
        raise ValueError(f"expected 56 PhiUSIIL columns; found {len(columns)}")
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "feature_inventory.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=[
                "feature_name",
                "source_definition",
                "classification",
                "url_string_reproducible",
                "offline_reproducible",
                "target_leakage_review",
                "production_allowlisted",
                "independent_approval_status",
                "notes",
            ],
        )
        writer.writeheader()
        for name in columns:
            if name in candidates:
                cls, rep, notes = (
                    "URL_ONLY",
                    "yes_candidate",
                    "Candidate only; independently verify extraction semantics and parser parity.",
                )
            elif name in ambiguous:
                cls, rep, notes = (
                    "UNKNOWN_OR_UNVERIFIED",
                    "unknown",
                    "Conservatively excluded; engineered/population semantics require publisher review.",
                )
            elif name in excluded:
                cls, rep, notes = (
                    "LABEL_OR_TARGET_LEAKAGE_RISK",
                    "no",
                    "Identifier or target field; never use as model input.",
                )
            else:
                cls, rep, notes = (
                    "HTML_OR_DOM_DEPENDENT",
                    "no",
                    "Not demonstrated reproducible from the submitted URL string.",
                )
            writer.writerow(
                {
                    "feature_name": name,
                    "source_definition": "See authoritative publisher documentation; definition not independently verified here.",
                    "classification": cls,
                    "url_string_reproducible": rep,
                    "offline_reproducible": "not_verified",
                    "target_leakage_review": "pending_independent_review",
                    "production_allowlisted": "false",
                    "independent_approval_status": "PENDING",
                    "notes": notes,
                }
            )
    allowlist = {
        "schema_version": "1.0.0",
        "dataset_id": "phiusiil_uci_967",
        "status": "PENDING_INDEPENDENT_REVIEW",
        "production_enabled": False,
        "candidate_url_only_features": sorted(candidates),
        "approved_features": [],
        "policy": "Candidates are not approved. Production extraction must reject all PhiUSIIL columns until independent approval and parity tests are recorded.",
    }
    (out_dir / "url_only_feature_allowlist.json").write_text(
        json.dumps(allowlist, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with (out_dir / "excluded_feature_register.csv").open(
        "w", encoding="utf-8", newline=""
    ) as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=["feature_name", "classification", "exclusion_reason", "review_status"],
        )
        writer.writeheader()
        for name in sorted(set(columns) - candidates):
            if name in ambiguous:
                cls, reason = (
                    "UNKNOWN_OR_UNVERIFIED",
                    "Ambiguous engineered/population feature; publisher calculation and inference-time availability unverified.",
                )
            elif name in excluded:
                cls, reason = (
                    "LABEL_OR_TARGET_LEAKAGE_RISK",
                    "Identifier or target; prohibited as model input.",
                )
            else:
                cls, reason = (
                    "HTML_OR_DOM_DEPENDENT",
                    "Not demonstrated reproducible from a URL string without page access.",
                )
            writer.writerow(
                {
                    "feature_name": name,
                    "classification": cls,
                    "exclusion_reason": reason,
                    "review_status": "PENDING_INDEPENDENT_REVIEW",
                }
            )
    return len(columns)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--register", type=Path, default=REGISTER)
    p.add_argument(
        "--report", type=Path, default=ROOT / "artifacts/phase2/governance_validation.json"
    )
    p.add_argument("--audit-report", type=Path)
    p.add_argument("--feature-output", type=Path, default=ROOT / "artifacts/phase2/phiusil")
    p.add_argument("--strict", action="store_true")
    a = p.parse_args(argv)
    result = validate(load_register(a.register))
    if a.audit_report:
        result["phiusiil_feature_inventory_columns"] = export_feature_inventory(
            a.audit_report, a.feature_output
        )
    a.report.parent.mkdir(parents=True, exist_ok=True)
    a.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    if a.strict and result["phase2_acceptance_status"] != "PHASE2_ACCEPTED":
        return 2
    return 1 if result["validation_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
