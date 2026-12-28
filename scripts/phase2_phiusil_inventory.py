#!/usr/bin/env python3
"""Build a 56-column PhiUSIIL inventory from the acquired immutable ZIP snapshot."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import zipfile
from collections import Counter
from pathlib import Path

VERSION = "1.0.0"
EXPECTED_COLUMNS = 56
CATEGORIES = {
    "URL_ONLY": "url_lexical_or_host_features",
    "UNKNOWN_OR_UNVERIFIED": "ambiguous_engineered_or_population_features",
    "LABEL_OR_TARGET_LEAKAGE_RISK": "excluded_identifier_and_target",
    "HTML_OR_DOM_DEPENDENT": "page_or_html_derived_or_not_proven_url_only",
}


def _dtype(observed_types: set[str]) -> str:
    if not observed_types:
        return "null"
    if observed_types == {"numeric"}:
        return "numeric"
    if observed_types == {"string"}:
        return "string"
    return "mixed"


def build_inventory(input_dir: Path, audit_report: Path, output_dir: Path) -> dict:
    manifests = []
    for path in sorted((input_dir / "manifests").glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("source_id") == "phiusiil_uci_967":
            manifests.append(payload)
    if len(manifests) != 1:
        raise ValueError("expected exactly one PhiUSIIL acquisition manifest")
    manifest = manifests[0]
    raw_path = input_dir / manifest["raw_snapshot"]["relative_path"]
    digest = hashlib.sha256(raw_path.read_bytes()).hexdigest()
    if digest != manifest["raw_snapshot"]["sha256"]:
        raise ValueError("PhiUSIIL raw snapshot SHA-256 mismatch")
    audit = json.loads(audit_report.read_text(encoding="utf-8"))
    groups = audit["datasets"]["phiusiil_uci_967"]["feature_inventory"]
    category_by_name = {}
    for category, key in CATEGORIES.items():
        for name in groups[key]:
            if name in category_by_name:
                raise ValueError(f"feature appears in multiple classifications: {name}")
            category_by_name[name] = category

    with zipfile.ZipFile(raw_path) as archive:
        matches = [
            m
            for m in archive.infolist()
            if not m.is_dir()
            and Path(m.filename).name.casefold() == "phiusiil_phishing_url_dataset.csv"
        ]
        if len(matches) != 1:
            raise ValueError("expected exactly one PhiUSIIL source CSV in acquired ZIP")
        raw = archive.read(matches[0])
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig", errors="strict")))
    columns = reader.fieldnames or []
    if len(columns) != EXPECTED_COLUMNS or len(set(columns)) != EXPECTED_COLUMNS:
        raise ValueError(f"expected exactly 56 unique source columns; found {len(columns)}")
    if set(columns) != set(category_by_name):
        raise ValueError(
            "audit feature classifications do not exactly match acquired source header"
        )

    nulls = Counter()
    uniques = {name: set() for name in columns}
    types = {name: set() for name in columns}
    row_count = 0
    for row_number, row in enumerate(reader, start=2):
        if None in row:
            raise ValueError(f"unexpected extra CSV values at row {row_number}")
        row_count += 1
        for name in columns:
            value = (row.get(name) or "").strip()
            if not value:
                nulls[name] += 1
                continue
            uniques[name].add(value)
            try:
                float(value)
                types[name].add("numeric")
            except ValueError:
                types[name].add("string")
    if row_count != manifest["record_count"]:
        raise ValueError(
            f"CSV row count {row_count} differs from manifest {manifest['record_count']}"
        )

    rows = []
    for name in columns:
        classification = category_by_name[name]
        url_only = classification == "URL_ONLY"
        page = classification == "HTML_OR_DOM_DEPENDENT"
        target = classification == "LABEL_OR_TARGET_LEAKAGE_RISK"
        rows.append(
            {
                "column_name": name,
                "data_type": _dtype(types[name]),
                "null_count": nulls[name],
                "unique_value_count": len(uniques[name]),
                "classification": classification,
                "url_string_compatible_candidate": "YES_CANDIDATE"
                if url_only
                else "NO"
                if page or target
                else "UNKNOWN",
                "requires_dns": "NO" if url_only else "YES" if page else "UNKNOWN",
                "requires_http": "NO" if url_only else "YES" if page else "UNKNOWN",
                "requires_html_dom": "NO" if url_only else "YES" if page else "UNKNOWN",
                "requires_external_metadata": "NO" if url_only else "UNKNOWN",
                "target_or_identifier_leakage_risk": "PROHIBITED_IDENTIFIER_OR_TARGET"
                if target
                else "REVIEW_REQUIRED",
                "production_decision": "CANDIDATE_NOT_APPROVED"
                if url_only
                else "EXCLUDE"
                if page or target
                else "REVIEW",
                "semantic_definition_status": "PENDING_PUBLISHER_METHOD_VERIFICATION",
                "collection_method_status": "PENDING_PUBLISHER_METHOD_VERIFICATION",
            }
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    csv_path = output_dir / "feature_inventory.csv"
    fields = list(rows[0])
    with csv_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    result = {
        "schema_version": "1.0.0",
        "audit_script_version": VERSION,
        "dataset_id": "phiusiil_uci_967",
        "source_snapshot_sha256": digest,
        "source_record_count": row_count,
        "source_column_count": len(columns),
        "source_columns_in_original_order": columns,
        "null_counts_verified_from_snapshot": True,
        "unique_counts_verified_from_snapshot": True,
        "semantic_definitions_independently_verified": False,
        "collection_methods_independently_verified": False,
        "production_url_only_allowlist": [],
        "production_enabled": False,
        "columns": rows,
        "limitations": [
            "Column names, data types, null counts and unique counts are computed from the exact acquired snapshot.",
            "Feature semantics and collection methods remain unverified until publisher documentation and independent review are completed.",
            "URL_ONLY means candidate from URL/host lexical data, not an approved production feature.",
            "No model training, tuning or protected-test evaluation was performed.",
        ],
    }
    json_path = output_dir / "feature_inventory.json"
    json_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("artifacts/phase2"))
    parser.add_argument(
        "--audit-report",
        type=Path,
        default=Path("artifacts/phase2/audit/phase2_quality_and_leakage_report.json"),
    )
    parser.add_argument("--output", type=Path, default=Path("artifacts/phase2/phiusil"))
    args = parser.parse_args(argv)
    result = build_inventory(args.input, args.audit_report, args.output)
    print(
        json.dumps(
            {
                k: result[k]
                for k in (
                    "dataset_id",
                    "source_snapshot_sha256",
                    "source_record_count",
                    "source_column_count",
                    "production_enabled",
                )
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
