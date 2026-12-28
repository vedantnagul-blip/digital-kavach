"""Evaluate pip-audit output against a narrow, expiring security exception.

The full, unfiltered pip-audit JSON report is always preserved. This policy only
accepts the exact Pillow advisory/version reviewed in the exception register;
all other findings and audit execution errors remain blocking.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any


def evaluate_report(
    report: dict[str, Any],
    audit_exit_code: int,
    exceptions: dict[str, Any],
    today: date | None = None,
) -> tuple[bool, str]:
    today = today or datetime.now(UTC).date()
    dependencies = report.get("dependencies")
    if not isinstance(dependencies, list):
        return False, "Invalid pip-audit report: dependencies must be a list."

    findings: list[tuple[str, str, str, list[str], list[str]]] = []
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            return False, "Invalid pip-audit report: malformed dependency entry."
        package = str(dependency.get("name", "")).lower().replace("_", "-")
        version = str(dependency.get("version", ""))
        vulnerabilities = dependency.get("vulns", [])
        if not isinstance(vulnerabilities, list):
            return False, f"Invalid vulnerability list for {package or 'unknown package'}."
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict) or not vulnerability.get("id"):
                return False, f"Invalid vulnerability entry for {package or 'unknown package'}."
            aliases = vulnerability.get("aliases")
            fix_versions = vulnerability.get("fix_versions")
            if not isinstance(aliases, list) or not isinstance(fix_versions, list):
                return False, (
                    f"Invalid advisory metadata for {package or 'unknown package'}: "
                    "aliases and fix_versions must both be explicit lists."
                )
            findings.append(
                (
                    package,
                    version,
                    str(vulnerability["id"]),
                    [str(alias) for alias in aliases],
                    [str(fix) for fix in fix_versions],
                )
            )

    if not findings:
        if audit_exit_code != 0:
            return False, (
                f"pip-audit exited {audit_exit_code} but the JSON report contains no findings; "
                "treating this as an audit execution/reporting error."
            )
        return True, "No known vulnerabilities found by pip-audit."

    if audit_exit_code != 1:
        return False, (
            f"pip-audit exited {audit_exit_code} with {len(findings)} reported finding(s); "
            "only exit code 1 is valid for a vulnerability finding."
        )

    registered = exceptions.get("exceptions")
    if not isinstance(registered, list):
        return False, "Security exception register is missing its exceptions list."

    accepted: list[str] = []
    rejected: list[str] = []
    for package, version, vuln_id, aliases, reported_fix_versions in findings:
        identifiers = {vuln_id, *aliases}
        match = next(
            (
                item
                for item in registered
                if isinstance(item, dict)
                and str(item.get("package", "")).lower().replace("_", "-") == package
                and identifiers.intersection(
                    {
                        str(item.get("vulnerability_id", "")),
                        *(str(alias) for alias in item.get("aliases", [])),
                    }
                )
            ),
            None,
        )
        label = f"{package} {version} {vuln_id}"
        if match is None:
            rejected.append(label + " (not explicitly allowlisted)")
            continue
        if version not in match.get("exact_affected_versions", []):
            rejected.append(label + " (version differs from reviewed exception)")
            continue
        if match.get("fix_versions_must_be_empty") and reported_fix_versions:
            rejected.append(label + " (exception is stale: pip-audit now reports a fix)")
            continue
        try:
            expires_on = date.fromisoformat(str(match["expires_on"]))
        except (KeyError, ValueError):
            rejected.append(label + " (missing/invalid exception expiry)")
            continue
        if today > expires_on:
            rejected.append(label + f" (exception expired {expires_on.isoformat()})")
            continue
        accepted.append(label)

    if rejected:
        return False, "Blocking vulnerability finding(s): " + "; ".join(rejected)
    return True, (
        "AUDIT WITH EXPLICIT TEMPORARY RISK ACCEPTANCE: "
        + "; ".join(accepted)
        + ". The vulnerability remains present; this is not a clean/zero-vulnerability audit."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--exceptions", required=True, type=Path)
    parser.add_argument("--audit-exit-code", required=True, type=int)
    args = parser.parse_args()

    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        exceptions = json.loads(args.exceptions.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Cannot read security audit evidence: {exc}", file=sys.stderr)
        return 2

    passed, message = evaluate_report(report, args.audit_exit_code, exceptions)
    print(message)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
