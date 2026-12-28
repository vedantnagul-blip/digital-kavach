#!/usr/bin/env python3
"""Audit a human-reviewed, public-source multilingual message validation CSV.

This checks provenance fields, labels, language coverage and exact duplicates.
It never prints message text and does not claim that a clean file is representative.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

LANGUAGES = {"en", "hi", "mr", "hinglish"}
LANGUAGE_ALIASES = {
    "english": "en",
    "hindi": "hi",
    "marathi": "mr",
    "hinglish": "hinglish",
    "en": "en",
    "hi": "hi",
    "mr": "mr",
}
REQUIRED = {
    "text",
    "label",
    "language",
    "origin",
    "source_id",
    "source_revision",
    "license",
    "reviewer_id",
    "review_status",
    "split",
}
SPACE = re.compile(r"\s+")


def _norm(text: str) -> str:
    return SPACE.sub(" ", text.strip()).casefold()


def audit_file(path: Path) -> dict:
    errors: list[str] = []
    labels: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    origins: Counter[str] = Counter()
    reviewers: set[str] = set()
    split_languages: dict[str, Counter[str]] = {"calibration": Counter(), "test": Counter()}
    split_labels: dict[str, Counter[str]] = {"calibration": Counter(), "test": Counter()}
    split_texts: dict[str, set[str]] = {"calibration": set(), "test": set()}
    seen: set[str] = set()
    duplicate_rows = 0
    rows = 0

    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        columns = set(reader.fieldnames or [])
        missing = sorted(REQUIRED - columns)
        if missing:
            return {
                "status": "blocked",
                "rows": 0,
                "missing_columns": missing,
                "errors": ["Required validation provenance/review columns are missing."],
                "language_counts": {},
                "label_counts": {},
                "duplicate_text_rows": 0,
                "reviewer_count": 0,
                "limitations": "Schema audit only; no accuracy claim.",
            }

        for line_number, row in enumerate(reader, start=2):
            rows += 1
            text = (row.get("text") or "").strip()
            label = (row.get("label") or "").strip().casefold()
            language_raw = (row.get("language") or "").strip().casefold()
            language = LANGUAGE_ALIASES.get(language_raw, language_raw)
            origin = (row.get("origin") or "").strip().casefold()
            source_id = (row.get("source_id") or "").strip()
            revision = (row.get("source_revision") or "").strip()
            licence = (row.get("license") or "").strip()
            reviewer = (row.get("reviewer_id") or "").strip()
            review_status = (row.get("review_status") or "").strip().casefold()
            split = (row.get("split") or "").strip().casefold()

            row_errors = []
            if not text:
                row_errors.append("empty text")
            if label not in {"scam", "safe"}:
                row_errors.append("label must be scam or safe")
            if language not in LANGUAGES:
                row_errors.append("language must be en, hi, mr or hinglish")
            if origin not in {"public_dataset", "public_advisory", "public_report"}:
                row_errors.append("origin must identify a public source; synthetic is not accepted")
            if not source_id or not revision or not licence:
                row_errors.append("source_id, immutable source_revision and license are required")
            if not reviewer or review_status != "approved":
                row_errors.append("a human reviewer_id and approved review_status are required")
            if split not in {"calibration", "test"}:
                row_errors.append(
                    "split must be calibration or test; keep the test split untouched"
                )

            if text:
                digest = hashlib.sha256(_norm(text).encode("utf-8")).hexdigest()
                if digest in seen:
                    duplicate_rows += 1
                seen.add(digest)
            if label in {"scam", "safe"}:
                labels[label] += 1
            if language in LANGUAGES:
                languages[language] += 1
            if origin:
                origins[origin] += 1
            if reviewer:
                reviewers.add(reviewer)
            if split in split_languages:
                if language in LANGUAGES:
                    split_languages[split][language] += 1
                if label in {"scam", "safe"}:
                    split_labels[split][label] += 1
                if text:
                    split_texts[split].add(hashlib.sha256(_norm(text).encode("utf-8")).hexdigest())
            if row_errors:
                errors.append(f"row {line_number}: " + "; ".join(row_errors))

    missing_languages = sorted(LANGUAGES - set(languages))
    if rows == 0:
        errors.append("validation file contains no records")
    if missing_languages:
        errors.append("missing language coverage: " + ", ".join(missing_languages))
    if labels["scam"] == 0 or labels["safe"] == 0:
        errors.append("both scam and safe labels must be present")
    if duplicate_rows:
        errors.append(f"{duplicate_rows} exact normalized duplicate rows require review")
    if split_texts["calibration"] & split_texts["test"]:
        errors.append(
            "exact normalized text overlap exists between calibration and untouched test splits"
        )
    for split_name in ("calibration", "test"):
        missing_split_languages = sorted(LANGUAGES - set(split_languages[split_name]))
        if missing_split_languages:
            errors.append(
                f"{split_name} split missing languages: " + ", ".join(missing_split_languages)
            )
        if split_labels[split_name]["scam"] == 0 or split_labels[split_name]["safe"] == 0:
            errors.append(f"{split_name} split must contain both scam and safe labels")

    return {
        "status": "candidate_for_manual_signoff" if not errors else "blocked",
        "rows": rows,
        "missing_columns": [],
        "language_counts": dict(sorted(languages.items())),
        "label_counts": dict(sorted(labels.items())),
        "origin_counts": dict(sorted(origins.items())),
        "split_language_counts": {k: dict(sorted(v.items())) for k, v in split_languages.items()},
        "split_label_counts": {k: dict(sorted(v.items())) for k, v in split_labels.items()},
        "duplicate_text_rows": duplicate_rows,
        "reviewer_count": len(reviewers),
        "errors": errors,
        "limitations": (
            "A clean audit proves schema/provenance fields and minimum language coverage only. "
            "It does not prove label correctness, source independence, near-duplicate absence, "
            "representativeness or real-world accuracy. A reviewer must inspect licence terms, "
            "source provenance, PII handling and source-family overlap before approval."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path, help="Human-reviewed public-source validation CSV")
    parser.add_argument(
        "--output", type=Path, default=Path("data/reports/message_validation_audit.json")
    )
    args = parser.parse_args()
    if not args.csv_path.is_file():
        parser.error(f"CSV file does not exist: {args.csv_path}")
    report = audit_file(args.csv_path)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["status"] == "candidate_for_manual_signoff" else 2


if __name__ == "__main__":
    raise SystemExit(main())
