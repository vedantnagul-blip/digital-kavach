# Pillow CVE remediation investigation — 2026-12-26

**PR:** [#35](https://github.com/vedantnagul-blip/digital-kavach/pull/35)  
**Branch:** `security/dependency-audit-remediation-2026-12-26`  
**Disposition:** upstream fix merged; no supported PyPI release available yet; dependency audit remains blocked.

## Verified upstream status

- Advisory: [GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9), CVE-2026-137940.
- Upstream fix PR: [python-pillow/Pillow#10641](https://github.com/python-pillow/Pillow/pull/10641), merged.
- Upstream fix commit: [f1d7ae17507a9131ee5f7599dd045a6ef4d40e08](https://github.com/python-pillow/Pillow/commit/f1d7ae17507a9131ee5f7599dd045a6ef4d40e08), verified GitHub signature.
- The fix guards the ImageMath I-mode integer divide and modulo operations and adds regression coverage for INT32_MIN / -1 and INT32_MIN % -1.
- The upstream release tracking issue is [#10276](https://github.com/python-pillow/Pillow/issues/10276), titled “Release Pillow 13.1.0 on January 2, 2027”; it remains open and schedules the release for 2027-01-02.
- At this review date, the upstream commit reports version `13.1.0.dev0`; this is a development snapshot, not a published stable PyPI release.

## Attempted source-snapshot remediation and rollback

A temporary pinned dependency to the exact upstream merged commit was tested on PR CI. Both Python 3.11 and Python 3.13 dependency-install jobs failed while building Pillow from source:

```
RequiredDependencyException: jpeg
The headers or library files could not be found for jpeg,
a required dependency when compiling Pillow from source.
```

This proves that the VCS source pin is not a drop-in supported dependency for the current build matrix. It would require platform-specific native JPEG build dependencies and further Windows validation. The source pin was therefore reverted rather than leaving CI broken or shipping a development snapshot as if it were a stable release.

A regression test now prevents an unverified `Pillow @ git+` source snapshot from being reintroduced into the default requirements.

## Current safe disposition

- Keep the supported PyPI dependency graph intact.
- Do not suppress or ignore the advisory.
- Do not claim the scanner passes.
- Do not install an unpublished version by guessing a version constraint.
- Keep the Pillow finding open until the official fixed release is published, installed, and validated across supported platforms.
- On/after the upstream release date, verify the actual PyPI release and advisory patched-version metadata before updating the dependency.

## Required closeout after release

1. Verify the official Pillow release and that the advisory marks the selected version fixed.
2. Add an explicit minimum Pillow version only if it is compatible with Streamlit/matplotlib and the full supported Python matrix.
3. Run the full Ubuntu/Windows matrix, project tests, `pip check`, SBOM generation, and unfiltered `pip-audit`.
4. Verify the exact installed Pillow version and that CVE-2026-137940 is absent from the audit output.
5. Update PR #35 with run IDs and artifacts. Keep the PR unmerged until all required checks pass.

**Result:** no false green status. The upstream code fix is merged, but the project's dependency vulnerability gate remains **BLOCKED** pending a published, buildable, tested release.
