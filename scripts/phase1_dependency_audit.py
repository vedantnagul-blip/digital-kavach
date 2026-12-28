#!/usr/bin/env python3
"""Generate a repository-wide static Python import/dependency inventory.

This is static analysis, not a runtime import tracer. Dynamic import targets,
entry points supplied externally, plugin discovery and conditional runtime
behavior may not be fully resolvable.
"""

from __future__ import annotations

import ast
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports" / "phase1"
EXCLUDED = {".venv", "venv", "__pycache__", ".git", "site-packages", "build", "dist"}


def module_name(path: Path) -> str:
    rel = path.relative_to(ROOT).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def resolve_relative(current: str, level: int, imported: str | None, *, is_package: bool) -> str:
    if level == 0:
        return imported or ""
    package = current.split(".") if is_package else current.split(".")[:-1]
    if level > 1:
        package = package[: max(0, len(package) - (level - 1))]
    suffix = imported or ""
    return ".".join(part for part in [*package, suffix] if part)


def is_unresolved_project_import(target: str, modules: set[str], top_levels: set[str]) -> bool:
    """Return whether a project-local dotted target is absent from the tree."""
    root_name = target.split(".")[0]
    if root_name not in top_levels:
        return False
    return (
        target != root_name
        and target not in modules
        and not any(name.startswith(target + ".") for name in modules)
    )


def main() -> int:
    files = sorted(
        p
        for p in ROOT.rglob("*.py")
        if not any(part in EXCLUDED for part in p.parts)
        and "reports" not in p.relative_to(ROOT).parts[:1]
    )
    modules = {module_name(p): p for p in files}
    top_levels = {name.split(".")[0] for name in modules}
    stdlib = getattr(sys, "stdlib_module_names", set())
    internal_edges: list[dict] = []
    external: dict[str, set[str]] = defaultdict(set)
    unresolved: list[dict] = []
    dynamic: list[dict] = []
    parse_errors: list[dict] = []
    entry_candidates: list[str] = []

    for path in files:
        current = module_name(path)
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (OSError, UnicodeError, SyntaxError) as exc:
            parse_errors.append({"path": str(path.relative_to(ROOT)), "error": str(exc)})
            continue

        if path.name in {"main.py", "app.py"} or path.parts[-2:-1] == ("scripts",):
            entry_candidates.append(str(path.relative_to(ROOT)))

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                targets = [(alias.name, node.lineno) for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                target = resolve_relative(
                    current, node.level, node.module, is_package=(path.name == "__init__.py")
                )
                targets = [(target, node.lineno)] if target else []
            else:
                targets = []

            for target, line in targets:
                root_name = target.split(".")[0]
                if target in modules or any(name.startswith(target + ".") for name in modules):
                    internal_edges.append(
                        {
                            "source": current,
                            "target": target,
                            "path": str(path.relative_to(ROOT)),
                            "line": line,
                            "kind": "static_import",
                        }
                    )
                elif is_unresolved_project_import(target, set(modules), top_levels):
                    # Namespace packages and generated modules may be legitimate;
                    # keep unresolved targets visible for manual review.
                    unresolved.append(
                        {
                            "source": current,
                            "target": target,
                            "path": str(path.relative_to(ROOT)),
                            "line": line,
                            "reason": "project import target does not resolve to a tracked Python module",
                        }
                    )
                elif root_name in top_levels:
                    internal_edges.append(
                        {
                            "source": current,
                            "target": root_name,
                            "path": str(path.relative_to(ROOT)),
                            "line": line,
                            "kind": "static_import",
                        }
                    )
                elif root_name in stdlib:
                    continue
                else:
                    external[root_name].add(str(path.relative_to(ROOT)))

            if isinstance(node, ast.Call):
                func = node.func
                is_dynamic = (isinstance(func, ast.Name) and func.id == "__import__") or (
                    isinstance(func, ast.Attribute)
                    and func.attr == "import_module"
                    and isinstance(func.value, ast.Name)
                    and func.value.id == "importlib"
                )
                if is_dynamic:
                    dynamic.append(
                        {
                            "path": str(path.relative_to(ROOT)),
                            "line": node.lineno,
                            "expression": ast.unparse(node)
                            if hasattr(ast, "unparse")
                            else "dynamic import",
                        }
                    )

    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in internal_edges:
        src, dst = edge["source"], edge["target"]
        if dst in modules:
            adjacency[src].add(dst)

    # Tarjan strongly-connected components; multi-node components and self-loops
    # are candidates for circular imports, not proof of runtime failure.
    index = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    low: dict[str, int] = {}
    cycles: list[list[str]] = []

    def strongconnect(node: str) -> None:
        nonlocal index
        indices[node] = low[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)
        for nxt in adjacency.get(node, set()):
            if nxt not in indices:
                strongconnect(nxt)
                low[node] = min(low[node], low[nxt])
            elif nxt in on_stack:
                low[node] = min(low[node], indices[nxt])
        if low[node] == indices[node]:
            component = []
            while True:
                item = stack.pop()
                on_stack.remove(item)
                component.append(item)
                if item == node:
                    break
            if len(component) > 1 or node in adjacency.get(node, set()):
                cycles.append(sorted(component))

    for name in sorted(modules):
        if name not in indices:
            strongconnect(name)

    module_report = {
        "schema_version": 1,
        "repository_root": str(ROOT),
        "analysis": "static AST import extraction",
        "limitations": [
            "Dynamic import targets and plugin discovery may not be statically resolvable.",
            "Conditional imports are recorded as edges but runtime reachability is not proven.",
            "A static cycle is a review candidate, not proof that runtime import fails.",
            "Only Python source files present in this checkout are inspected.",
        ],
        "module_count": len(modules),
        "modules": [
            {"module": name, "path": str(path.relative_to(ROOT))}
            for name, path in sorted(modules.items())
        ],
        "entry_point_candidates": sorted(set(entry_candidates)),
        "internal_import_edges": internal_edges,
        "dynamic_import_sites": dynamic,
        "unresolved_imports": unresolved,
        "parse_errors": parse_errors,
        "circular_import_components": cycles,
    }
    dependency_report = {
        "schema_version": 1,
        "analysis": "external top-level imports observed in Python AST",
        "dependencies": [
            {"import_name": name, "used_by": sorted(paths)}
            for name, paths in sorted(external.items())
        ],
        "limitations": [
            "Import names are not guaranteed to equal distribution names.",
            "This is not a lockfile or a complete transitive dependency/SBOM audit.",
            "Optional and platform-conditional imports require manual review.",
        ],
    }

    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "import_graph.json").write_text(
        json.dumps(module_report, indent=2) + "\n", encoding="utf-8"
    )
    (REPORTS / "dependency_graph.json").write_text(
        json.dumps(dependency_report, indent=2) + "\n", encoding="utf-8"
    )
    summary = [
        "# Static Python dependency/import graph",
        "",
        f"- Python modules: {len(modules)}",
        f"- Internal import edges: {len(internal_edges)}",
        f"- External import roots: {len(external)}",
        f"- Dynamic import sites: {len(dynamic)}",
        f"- Parse errors: {len(parse_errors)}",
        f"- Circular import components: {len(cycles)}",
        "",
        "This is static AST evidence, not a runtime import trace or complete SBOM.",
        "Review every reported cycle and dynamic import manually.",
        "",
        "## Circular import candidates",
        "",
        *([f"- {', '.join(c)}" for c in cycles] or ["- None detected by this static pass."]),
        "",
        "## Dynamic import sites",
        "",
        *(
            [f"- {x['path']}:{x['line']} — `{x['expression']}`" for x in dynamic]
            or ["- None detected by this static pass."]
        ),
        "",
        "## Parse errors",
        "",
        *([f"- {x['path']}: {x['error']}" for x in parse_errors] or ["- None."]),
        "",
        "Machine-readable details: `reports/phase1/import_graph.json` and `reports/phase1/dependency_graph.json`.",
    ]
    (ROOT / "docs" / "PHASE_1" / "DEPENDENCY_IMPORT_GRAPH.md").write_text(
        "\n".join(summary) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "module_count": len(modules),
                "internal_import_edges": len(internal_edges),
                "external_import_roots": len(external),
                "dynamic_import_sites": len(dynamic),
                "parse_errors": len(parse_errors),
                "circular_import_components": cycles,
                "reports": [
                    "reports/phase1/import_graph.json",
                    "reports/phase1/dependency_graph.json",
                    "docs/PHASE_1/DEPENDENCY_IMPORT_GRAPH.md",
                ],
            },
            indent=2,
        )
    )
    return 1 if parse_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
