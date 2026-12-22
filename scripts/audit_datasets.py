#!/usr/bin/env python3
"""Audit committed message datasets without downloading or modifying source data."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from datasets.registry import SOURCES  # noqa: E402

DATA = ROOT / "data"
REPORT = DATA / "reports" / "dataset_audit.json"
LABELS = {"scam", "safe", "spam", "ham", "1", "0", "phishing", "legitimate"}
_WS = re.compile(r"\s+")


def _normalise_text(value: str) -> str:
    return _WS.sub(" ", (value or "").strip()).casefold()


def audit_csv(path: Path) -> dict[str, Any]:
    """Return row, label, language, duplicate and schema diagnostics for a CSV."""
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        columns = reader.fieldnames or []
        rows = list(reader)

    missing_columns = [name for name in ("text", "label") if name not in columns]
    labels = Counter()
    languages = Counter()
    patterns = Counter()
    empty_text = 0
    missing_label = 0
    invalid_labels = 0
    exact_texts: dict[str, set[str]] = defaultdict(set)
    duplicate_rows = 0
    seen_rows: set[tuple[tuple[str, str], ...]] = set()

    for row in rows:
        text = (row.get("text") or "").strip()
        label = (row.get("label") or "").strip().casefold()
        language = (row.get("language") or "unknown").strip().casefold() or "unknown"
        pattern = (row.get("pattern_id") or "").strip()
        if not text:
            empty_text += 1
        if not label:
            missing_label += 1
        else:
            labels[label] += 1
            if label not in LABELS:
                invalid_labels += 1
        languages[language] += 1
        if pattern:
            patterns[pattern] += 1
        if text:
            exact_texts[_normalise_text(text)].add(label)
        row_key = tuple(sorted((str(k), str(v or "")) for k, v in row.items()))
        if row_key in seen_rows:
            duplicate_rows += 1
        seen_rows.add(row_key)

    conflicting_text_groups = sum(1 for values in exact_texts.values() if len(values) > 1)
    return {
        "file": (str(path.relative_to(ROOT)).replace("\\", "/") if path.is_relative_to(ROOT) else path.name),
        "rows": len(rows),
        "columns": columns,
        "missing_required_columns": missing_columns,
        "label_counts": dict(sorted(labels.items())),
        "language_counts": dict(sorted(languages.items())),
        "pattern_family_count": len(patterns),
        "pattern_family_sizes": dict(sorted(patterns.items())),
        "empty_text_rows": empty_text,
        "missing_label_rows": missing_label,
        "invalid_label_rows": invalid_labels,
        "exact_duplicate_rows": duplicate_rows,
        "conflicting_exact_text_groups": conflicting_text_groups,
        "status": "ok" if not (missing_columns or empty_text or missing_label or invalid_labels) else "review_required",
    }


def build_audit(data_root: Path = DATA) -> dict[str, Any]:
    """Audit tracked synthetic datasets and identify exact holdout overlap."""
    synthetic_dir = data_root / "synthetic"
    files = sorted(synthetic_dir.glob("*.csv")) if synthetic_dir.exists() else []
    datasets = [audit_csv(path) for path in files]
    by_name = {Path(item["file"]).name: item for item in datasets}

    train_path = synthetic_dir / "indian_scam_messages.csv"
    holdout_path = synthetic_dir / "indian_holdout_eval.csv"
    overlap: dict[str, Any] = {"checked": False, "exact_text_overlap_rows": None}
    if train_path.exists() and holdout_path.exists():
        def texts(path: Path) -> set[str]:
            with path.open("r", encoding="utf-8-sig", newline="") as stream:
                return {_normalise_text(row.get("text", "")) for row in csv.DictReader(stream)
                        if _normalise_text(row.get("text", ""))}
        common = texts(train_path) & texts(holdout_path)
        overlap = {"checked": True, "exact_text_overlap_rows": len(common),
                   "overlap_detected": bool(common)}

    warnings = [
        "Synthetic Indian-language messages are not independent human-labelled traffic.",
        "Language tags describe the dataset authoring language; mixed-code text may still occur.",
        "A clean exact-duplicate check does not rule out paraphrase or semantic leakage.",
        "Source licensing must be verified from each publisher; this audit does not grant redistribution rights.",
    ]
    if not files:
        warnings.append("No committed synthetic CSV datasets were found.")
    return {
        "schema_version": 1,
        "datasets": datasets,
        "holdout_overlap": overlap,
        "warnings": warnings,
        "dataset_count": len(datasets),
        "source_licensing": {
            key: {"name": spec.name, "licence": spec.licence,
                  "usage_restrictions": spec.usage_restrictions,
                  "verification_status": spec.verification_status}
            for key, spec in SOURCES.items()
        },
        "total_rows": sum(item["rows"] for item in datasets),
        "status": ("review_required" if any(item["status"] != "ok" for item in datasets)
                   or overlap.get("overlap_detected") else "audited_with_limitations"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=REPORT)
    args = parser.parse_args()
    result = build_audit()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if result["status"] == "review_required" else 0


if __name__ == "__main__":
    raise SystemExit(main())
