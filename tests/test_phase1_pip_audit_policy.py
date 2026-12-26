from __future__ import annotations

from datetime import date

from scripts.check_pip_audit_policy import evaluate_report


def _report(findings):
    return {
        "dependencies": [
            {"name": name, "version": version, "vulns": vulns}
            for name, version, vulns in findings
        ]
    }


def _exceptions():
    return {
        "exceptions": [{
            "package": "pillow",
            "vulnerability_id": "CVE-2026-137940",
            "aliases": ["GHSA-rr9w-vmjp-9cg9"],
            "exact_affected_versions": ["13.0.0"],
            "fix_versions_must_be_empty": True,
            "fix_versions": [],
            "expires_on": "2027-01-09",
        }]
    }


def _pillow_vuln():
    return {
        "id": "CVE-2026-137940",
        "aliases": ["GHSA-rr9w-vmjp-9cg9"],
        "fix_versions": [],
    }


def test_clean_audit_requires_zero_exit_code():
    passed, message = evaluate_report(_report([]), 0, _exceptions())
    assert passed
    assert "No known vulnerabilities" in message


def test_exact_pillow_finding_is_accepted_as_temporary_risk_not_clean_audit():
    passed, message = evaluate_report(
        _report([("pillow", "13.0.0", [_pillow_vuln()])]),
        1,
        _exceptions(),
        today=date(2026, 12, 26),
    )
    assert passed
    assert "TEMPORARY RISK ACCEPTANCE" in message
    assert "not a clean/zero-vulnerability audit" in message


def test_unlisted_package_vulnerability_still_fails():
    passed, message = evaluate_report(
        _report([("requests", "2.34.2", [{"id": "CVE-UNKNOWN"}])]),
        1,
        _exceptions(),
        today=date(2026, 12, 26),
    )
    assert not passed
    assert "not explicitly allowlisted" in message


def test_different_pillow_version_fails_closed():
    passed, message = evaluate_report(
        _report([("pillow", "12.3.0", [_pillow_vuln()])]),
        1,
        _exceptions(),
        today=date(2026, 12, 26),
    )
    assert not passed
    assert "version differs" in message


def test_expired_exception_fails_closed():
    passed, message = evaluate_report(
        _report([("pillow", "13.0.0", [_pillow_vuln()])]),
        1,
        _exceptions(),
        today=date(2027, 1, 10),
    )
    assert not passed
    assert "exception expired" in message


def test_exception_becomes_blocking_when_advisory_lists_a_fix():
    exception = _exceptions()
    exception["exceptions"][0]["fix_versions"] = ["13.1.0"]
    passed, message = evaluate_report(
        _report([("pillow", "13.0.0", [_pillow_vuln()])]),
        1,
        exception,
        today=date(2026, 12, 26),
    )
    assert not passed
    assert "advisory now lists a fix" in message


def test_audit_tool_error_is_not_mistaken_for_a_vulnerability_exit():
    passed, message = evaluate_report(
        _report([("pillow", "13.0.0", [_pillow_vuln()])]),
        2,
        _exceptions(),
        today=date(2026, 12, 26),
    )
    assert not passed
    assert "audit execution/reporting error" not in message
    assert "only exit code 1 is valid" in message


def test_exit_code_one_without_reported_findings_fails_closed():
    passed, message = evaluate_report(_report([]), 1, _exceptions())
    assert not passed
    assert "contains no findings" in message
