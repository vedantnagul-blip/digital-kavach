# P1.04 — Code quality, typing and static analysis (Preparatory Audit)

**Execution branch:** `arena/c46d88c8-digital-kavach`  
**Base commit:** `39db3bbaf673214e0a7070816c1ae7d143d918c3` (`main`, after PR #55 merge)  
**Audit date:** 2026-12-28  
**Sub-phase status:** **BLOCKED** — prerequisite `P1.03` is not formally `ACCEPTED` (authorized legal/license disposition remains pending).  
**Scope note:** Safe preparatory inspection only. No source code, dependency locks, or CI workflows were modified, and the `P1.03` gate is not bypassed.

---

## 1. Prerequisite & Gate Check

| Gate | Status | Evidence |
|---|---|---|
| `P1.01` Repository architecture and baseline audit | `ACCEPTED` | PR #42 merged (`10d5533bb32c686ead99ceb58f553525bde5688c`) |
| `P1.02` Python compatibility and environment reproducibility | `ACCEPTED` | PR #49 merged (`e2adc0f2ca9c4d18aa2624f01d6e2108ae483941`) |
| `P1.03` Dependency inventory and supply-chain baseline | `NOT ACCEPTED` | PR #52, #54, #55 merged; authorized written legal/license disposition pending; temporary `pillow==13.0.0` (`CVE-2026-137940`) exception expires `2027-01-09` |
| Phase 2 governance & technical acceptance | `BLOCKED` | Five external governance approvals pending; Phase 3 model training prohibited |

Because `P1.04` depends on `P1.03 ACCEPTED`, implementation of automated code-quality tooling, `pyproject.toml` configuration, and CI enforcement is deferred until `P1.03` is formally accepted.

---

## 2. Current Repository Baseline (Inspected 2026-12-28)

### 2.1 Configuration files
- `pyproject.toml`: **Absent**
- `setup.cfg` / `setup.py`: **Absent**
- `ruff.toml` / `.flake8` / `mypy.ini` / `.pre-commit-config.yaml`: **Absent**

### 2.2 Python source footprint
- Tracked Python modules: **126** across `app.py`, `main.py`, `config/`, `database/`, `datasets/`, `detection/`, `features/`, `models/`, `scripts/`, `tests/`, and `threat_intelligence/`.

### 2.3 Existing automated static checks in CI
| Workflow | Current checks | Gap relative to P1.04 |
|---|---|---|
| `.github/workflows/python-tests.yml` | `python -m compileall -q .` and `python -m pytest -q` on Python 3.11 and 3.13 | No formatter, linter, type checker, complexity check, or security static analyzer (`bandit`) |
| `.github/workflows/phase1-static-audit.yml` | `python scripts/phase1_dependency_audit.py` (AST import graph & parse errors) | Checks import structure and syntax only; does not check style, types, dead code, or security anti-patterns |

### 2.4 Sandbox tool availability
Checked via `which` under Python `3.11.2`: none of `pytest`, `ruff`, `flake8`, `mypy`, `black`, `isort`, `bandit`, or `pylint` are pre-installed in the current sandbox environment.

---

## 3. Recommended P1.04 Implementation Plan (Once P1.03 is ACCEPTED)

1. Add a centralized `pyproject.toml` configuring:
   - **Formatting & linting:** `ruff` (replacing overlapping `flake8`/`isort`/`black` where appropriate) with a conservative initial rule set (`E`, `F`, `I`, `B`, `UP`) and narrow, documented per-file ignores.
   - **Type checking:** `mypy` in incremental mode starting with core modules (`config/`, `detection/`, `features/`, `database/`), avoiding blanket `# type: ignore`.
   - **Security static analysis:** `bandit` scoped to non-test source directories, recording justified exclusions inline.
2. Add dev-only quality dependencies to `requirements-dev.txt` and regenerate `requirements-dev.lock` with SHA-256 hashes (do **not** pollute runtime `requirements.txt` / `requirements.lock`).
3. Fix actionable defects incrementally without changing detection semantics.
4. Add a dedicated CI job (least-privilege `permissions: contents: read`) running `ruff check`, `ruff format --check`, `mypy`, and `bandit`.
5. Run full regression tests and verify CI passes before opening a reviewable PR.

---

## 4. Acceptance Table

| Criterion | Status | Evidence |
|---|---|---|
| Prerequisite `P1.03` formally `ACCEPTED` | **BLOCKED** | Legal/license disposition pending |
| Formatting/linting/typing/static-analysis baseline inspected | **PASS** | Section 2 of this report |
| Centralized config (`pyproject.toml`) added | **PENDING** | Blocked by `P1.03` |
| Tools added to dev lock & CI enforcement added | **PENDING** | Blocked by `P1.03` |
| Actionable defects fixed with regression tests | **PENDING** | Blocked by `P1.03` |
