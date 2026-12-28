from datetime import date

from scripts.check_pip_audit_policy import evaluate_report


def report_for(
    package="pillow", version="13.0.0", vuln_id="CVE-2026-137940", aliases=None, fix_versions=None
):
    return {
        "dependencies": [
            {
                "name": package,
                "version": version,
                "vulns": [
                    {
                        "id": vuln_id,
                        "aliases": aliases or ["GHSA-rr9w-vmjp-9cg9"],
                        "fix_versions": fix_versions or [],
                    }
                ],
            }
        ]
    }


def exception_register(package="pillow", version="13.0.0", expires_on="2027-01-09"):
    return {
        "exceptions": [
            {
                "package": package,
                "vulnerability_id": "CVE-2026-137940",
                "aliases": ["GHSA-rr9w-vmjp-9cg9"],
                "exact_affected_versions": [version],
                "fix_versions_must_be_empty": True,
                "expires_on": expires_on,
            }
        ]
    }


def test_clean_report_requires_success_exit_code():
    passed, message = evaluate_report({"dependencies": []}, 0, {"exceptions": []})
    assert passed and "No known vulnerabilities" in message


def test_empty_report_with_nonzero_exit_fails_closed():
    passed, message = evaluate_report({"dependencies": []}, 2, {"exceptions": []})
    assert not passed and "audit execution/reporting error" in message


def test_unexcepted_vulnerability_blocks():
    passed, message = evaluate_report(report_for(), 1, {"exceptions": []})
    assert not passed and "not explicitly allowlisted" in message


def test_exact_version_is_required():
    passed, message = evaluate_report(
        report_for(version="13.0.1"), 1, exception_register(), today=date(2027, 1, 1)
    )
    assert not passed and "version differs" in message


def test_exception_expiry_date_is_inclusive():
    passed, message = evaluate_report(report_for(), 1, exception_register(), today=date(2027, 1, 9))
    assert passed and "TEMPORARY RISK ACCEPTANCE" in message


def test_exception_is_expired_from_following_day():
    passed, message = evaluate_report(
        report_for(), 1, exception_register(), today=date(2027, 1, 10)
    )
    assert not passed and "expired" in message


def test_reported_fix_makes_exception_stale():
    passed, message = evaluate_report(
        report_for(fix_versions=["13.0.1"]), 1, exception_register(), today=date(2027, 1, 1)
    )
    assert not passed and "exception is stale" in message


def test_wrong_audit_exit_code_with_findings_fails():
    passed, message = evaluate_report(report_for(), 0, exception_register())
    assert not passed and "only exit code 1 is valid" in message
