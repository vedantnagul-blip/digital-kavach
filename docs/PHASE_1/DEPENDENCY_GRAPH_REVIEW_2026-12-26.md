# Phase 1 — dependency/import graph review

**Source tree:** Python source paths on `main` at `cdeb19c657b1f42ced09d609526edcf327006e3f`  
**Generated from:** execution branch commit `f323e93b2b05f481bb025a726e578b77e43fc1a5`; this branch changed documentation/workflow only and did not change Python source files.  
**Workflow run:** [51962307064](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51962307064)  
**Artifact:** `phase1-static-import-graph`, artifact ID `17917855435`  
**Artifact SHA-256:** `e6c0b65a1afb5bd1e5e6b59f7780c813d6e3ef4c6e422ba9a77d31ffbad6be09`

## Generator result

The static AST audit completed successfully and the uploaded ZIP was downloaded and inspected.

| Metric | Result |
|---|---:|
| Python modules | 103 |
| Internal static import edges | 266 |
| External top-level import roots | 13 |
| Entry-point candidates (heuristic) | 22 |
| Unresolved project import targets | 0 |
| Parse errors | 0 |
| Detected dynamic import sites | 0 |
| Circular import components | 0 |

The three uploaded files are:
- `reports/phase1/import_graph.json`
- `reports/phase1/dependency_graph.json`
- `docs/PHASE_1/DEPENDENCY_IMPORT_GRAPH.md`

## External import roots observed

`bs4`, `joblib`, `lightgbm`, `matplotlib`, `numpy`, `pandas`, `pytest`, `requests`, `scipy`, `sklearn`, `sqlalchemy`, `streamlit`, `tldextract`.

The import-root to distribution-name mapping must account for aliases: `bs4` is provided by `beautifulsoup4`, `sklearn` by `scikit-learn`, and `sqlalchemy` by `SQLAlchemy`.

## Declared dependency comparison

The current `requirements.txt` declares the following packages for which the AST graph found no direct static import root in tracked Python files:

- `dnspython`
- `python-whois`
- `pydantic`
- `seaborn`
- `imbalanced-learn`

This is a review queue, **not proof that the dependencies are unused**: optional integrations, runtime plugins, transitive imports, and dynamic loading are not fully captured by AST extraction. `pytest` is a test dependency; `lightgbm` is marked optional in requirements.

The requirements file uses version ranges and the tracked tree contains no dependency lockfile. A complete transitive SBOM, licence inventory and vulnerability scan have not been established.

## Manual review and limitations

- The graph contains no parse errors or unresolved project import targets in this static pass.
- No cycle candidates were reported.
- No dynamic import sites matching the generator's recognized syntactic forms were reported.
- All 13 external import roots were enumerated and compared with declared requirements, including the five declared-but-not-statically-observed dependencies above.
- The graph's entry-point candidates are filename-based heuristics, not a verified runtime entry-point registry.
- The generator is static AST analysis. It does not prove import execution, runtime reachability, conditional/platform paths, package metadata compatibility, plugin discovery, or complete dependency closure.
- A zero dynamic-import count is not proof that no dynamic loading mechanism exists.
- The complete set of 266 edges has not undergone a line-by-line semantic review. Therefore this artifact is **generated and summary-reviewed**, not a complete runtime dependency validation.

## Gate result

**Static graph generation: PASS.**  
**Graph summary/exception review: PASS.**  
**Complete edge-by-edge review, clean-environment runtime imports, dependency lock/SBOM and vulnerability review: BLOCKED / NOT VERIFIED.**

The artifact is retained by GitHub Actions with the ID and digest above. It was not manually committed as large generated JSON files to the source tree.
