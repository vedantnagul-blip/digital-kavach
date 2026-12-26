# Pillow CVE-2026-137940 — live root-cause analysis

**Review date:** 2026-12-26  
**Repository:** `vedantnagul-blip/digital-kavach`  
**Base branch:** `main` at `ac933fd245c97dee933a2dae4450a703a51e5ff6`  
**Reviewed branch:** `security/dependency-audit-remediation-2026-12-26`  
**Reviewed PR head:** `743fddd5595d29f64e19e51aac986ece90f80787`  
**PR:** [#35](https://github.com/vedantnagul-blip/digital-kavach/pull/35)

## Executive finding

The CI failure is a genuine dependency vulnerability finding, not an application test failure.

The workflow's runtime supply-chain job successfully installs the requirements, smoke-imports core modules, and generates a CycloneDX SBOM. It then fails only at the unfiltered command:

```bash
pip-audit --requirement requirements.txt --format json --output reports/phase1/pip-audit.json
```

Latest relevant run: [51968690346](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51968690346), job `160678342735`. The job log confirms: `Found 1 known vulnerability in 1 package`; the test matrix jobs on Windows/Ubuntu with Python 3.11/3.12 passed. Artifact `phase1-runtime-supply-chain`, ID `17919832748`, contains the audit JSON and SBOM.

The existing dependency-vulnerability report identifies the resolved vulnerable package as Pillow 13.0.0. The live PyPI page reviewed on 2026-12-26 lists 13.0.0 as the latest published Pillow release; the advisory currently says affected versions <=13.0.0 and no patched release. The current run's audit JSON itself is retained in the artifact; the connector could inspect the job log and artifact metadata but could not unpack the binary artifact here. Therefore 13.0.0 is supported by the prior recorded resolution and current PyPI release metadata, but the exact version field should be reconfirmed directly from the downloaded JSON/SBOM before final closeout.

## Root cause: dependency graph

The tracked `requirements.txt` does not directly declare Pillow. It declares both:

- `streamlit>=1.35,<2.0`
- `matplotlib>=3.7`

Both dependency families require Pillow transitively:

- Streamlit's published package metadata declares Pillow as a runtime dependency (the current upstream dependency declaration uses `pillow>=9.2.0,<14`).
- Matplotlib's package metadata declares `pillow>=9`.

Thus Pillow has at least two independent dependency paths in the current declared dependency set. Removing Streamlit alone would not remove Pillow while Matplotlib remains. Removing Matplotlib alone would not remove Pillow while Streamlit remains. Neither removal is justified: Streamlit is the supported browser UI, and Matplotlib is part of the declared visualization/analysis stack.

This corrects any oversimplified explanation that Streamlit is the sole parent dependency.

## Source-code exposure review

The repository's previously generated AST dependency graph covers 103 Python modules, 266 internal import edges, 13 external import roots, zero parse errors, and zero recognized dynamic import sites. Its external roots include `streamlit` and `matplotlib`, but not `PIL`/ `Pillow`. The graph is static evidence, not proof of all runtime behavior.

Reviewed `app.py`:
- Imports Streamlit and the local detection engine.
- Accepts text through a Streamlit text area.
- Supports a `qr` scan type as a QR payload string; it does not expose an image-file upload control.
- Does not import Pillow, `PIL.Image`, `PIL.ImageMath`, or TIFF processing APIs.

Reviewed tracked test file `tests/test_streamlit_app.py`: it exercises text payload scanning and app startup; it does not exercise Pillow image decoding.

The advisory's trigger requires an application to process an untrusted mode-I TIFF image and invoke Pillow ImageMath integer division or modulo with a -1 operand. No direct first-party source call to Pillow ImageMath or TIFF image upload path was identified in the reviewed static graph and UI entry point. Accordingly, **the specific vulnerable operation has not been shown reachable through the current first-party Digital Kavach UI path**.

This is not a proof of zero exposure: the full transitive third-party runtime behavior and any deployment-specific extension/plugin paths have not been exhaustively instrumented. The installed affected package remains a supply-chain finding and the unfiltered audit must remain failing.

## Official upstream patch and compatibility

The upstream Pillow fix commit is `f1d7ae17507a9131ee5f7599dd045a6ef4d40e08`, merged via Pillow PR #10641. The advisory lists no patched version as of the review date. Pillow's release tracker schedules 13.1.0 for 2027-01-02; PyPI reviewed on 2026-12-26 lists 13.0.0 as latest.

The prior VCS pin to the merged development commit was trialed and reverted because source builds failed on hosted Linux runners due to missing JPEG development headers. This is consistent with Pillow's source-build documentation, which states libjpeg and zlib are required by default. Do not reintroduce the development snapshot as a production dependency.

Compatibility outlook for the eventual stable release: Streamlit's current Pillow upper bound is <14 and Matplotlib's minimum is >=9, so a published 13.1.x release is within those declared ranges. This is a metadata-level compatibility indication only; it must still be verified by clean installs and tests on Windows and Ubuntu for all supported Python versions.

## Most efficient safe remediation

1. Keep both supported application dependencies; do not remove Streamlit or Matplotlib merely to silence the scanner.
2. Do not pin an unreleased version, install an unverified VCS snapshot, add an ignore, or weaken the audit.
3. When the official fixed Pillow release is published and the advisory marks it patched, add an explicit lower bound (expected `Pillow>=13.1.0`, only after verifying the actual release and advisory) so future resolution cannot silently return an affected version.
4. Re-resolve on Python 3.11/3.12 and Windows/Ubuntu; inspect `pip show Pillow`, `pip check`, `pip inspect`, the dependency tree, SBOM component version and unfiltered `pip-audit` JSON.
5. Run the full test suite, Streamlit startup smoke test, and existing QR-payload scan tests.
6. Confirm no affected Pillow version remains in the resolved graph and the advisory is absent from audit output.

## Required residual-risk controls while upstream release is pending

- Do not add or enable TIFF image uploads or image decoding through Pillow without a separate security review.
- Do not call `PIL.ImageMath` on untrusted images; specifically avoid the vulnerable I-mode integer division/modulo operation.
- Keep current QR handling as text payload parsing unless image decoding is separately reviewed.
- Treat the audit as FAIL/BLOCKED; these precautions do not patch Pillow or clear the package finding.

## Evidence references

- PR #35 current state and head: https://github.com/vedantnagul-blip/digital-kavach/pull/35
- Latest failed runtime supply-chain workflow: https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51968690346
- GitHub-reviewed advisory: https://github.com/advisories/GHSA-rr9w-vmjp-9cg9
- PyPI Pillow release history: https://pypi.org/project/pillow/
- Streamlit package metadata: https://pypi.org/project/streamlit/
- Streamlit dependency declaration: https://github.com/streamlit/streamlit/blob/develop/lib/pyproject.toml
- Matplotlib dependency declaration: https://github.com/matplotlib/matplotlib/blob/main/pyproject.toml
- Pillow source-build requirements: https://github.com/python-pillow/Pillow/blob/main/docs/installation/building-from-source.rst
- Pillow upstream fix: https://github.com/python-pillow/Pillow/commit/f1d7ae17507a9131ee5f7599dd045a6ef4d40e08
- Pillow 13.1.0 release tracker: https://github.com/python-pillow/Pillow/issues/10276

## Decision

**Root cause:** affected Pillow is pulled transitively through both Streamlit and Matplotlib dependency paths.

**First-party vulnerable-operation reachability:** not identified in the reviewed UI/source paths; not proven absent from all transitive runtime behavior.

**Permanent remediation:** BLOCKED UPSTREAM as of 2026-12-26; no patched stable PyPI release is published.

**Dependency vulnerability audit:** FAIL.

**Production security acceptance:** BLOCKED.

Do not represent this finding as fixed until the official patched release is installed and all required audit and compatibility checks pass.
