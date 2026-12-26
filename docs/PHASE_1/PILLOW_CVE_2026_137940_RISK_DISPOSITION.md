# Pillow CVE-2026-137940 — temporary dependency risk disposition

**Status:** temporary, narrowly scoped risk acceptance; not a vulnerability fix  
**Reviewed:** 2026-12-26  
**Expires:** 2027-01-09 (inclusive)  
**Affected runtime package:** Pillow 13.0.0, installed transitively by Streamlit 1.69.0

## Evidence

The latest unfiltered CI report (reports/phase1/pip-audit.json, run 51977308319) found exactly one vulnerable package: Pillow 13.0.0, CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9. The report lists no fixed versions. The official GitHub-reviewed advisory says affected versions are through 13.0.0 and lists no patched release.

The issue is specific: an application must execute Pillow ImageMath integer division or modulo using attacker-controlled mode-I image pixels with a divisor of -1. The current Streamlit entrypoint accepts text, URLs and QR payload text; it has no image/file upload control and does not import or invoke PIL.ImageMath.

## CI treatment

- CI always runs the unfiltered pip-audit command and preserves its original JSON report and SBOM.
- A separate fail-closed policy evaluator accepts only this exact package, advisory and version, only while the upstream advisory has no fix, and only until the expiry date.
- Any other vulnerability, a different Pillow version, an upstream fixed version becoming available, malformed evidence, an audit execution error, or an expired exception fails CI.
- Regression tests guard the assumptions that the Streamlit entrypoint does not import PIL.ImageMath or expose a Streamlit upload entrypoint.

This does not mean the dependency is patched or that the audit found zero vulnerabilities. The CI result must be described as passing with an explicit temporary risk acceptance.

## Required removal

As soon as a stable patched Pillow release is published and available for the supported Python/OS matrix, pin a compatible fixed version, remove the exception, and require a clean unfiltered pip-audit result. Do not renew the exception automatically. If no stable fix is available by 2027-01-09, the exception expires and the security job fails closed until a new, evidence-backed decision is made.
