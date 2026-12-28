"""Tests for the real-snapshot PhiUSIIL feature inventory builder."""

import csv
import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "phase2_phiusil_inventory", ROOT / "scripts/phase2_phiusil_inventory.py"
)
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


def _fixture(tmp_path):
    names = [f"f{i}" for i in range(54)] + ["FILENAME", "label"]
    # 22 URL lexical, 3 ambiguous, 29 page-derived, and two identifier/target fields.
    groups = {
        "url_lexical_or_host_features": names[:22],
        "ambiguous_engineered_or_population_features": names[22:25],
        "page_or_html_derived_or_not_proven_url_only": names[25:54],
        "excluded_identifier_and_target": names[54:],
    }
    input_dir = tmp_path / "input"
    (input_dir / "raw").mkdir(parents=True)
    (input_dir / "manifests").mkdir()
    archive_path = input_dir / "raw" / "phi.zip"
    payload = io.StringIO()
    writer = csv.writer(payload)
    writer.writerow(names)
    writer.writerow([str(i) for i in range(56)])
    writer.writerow([str(i + 1) for i in range(56)])
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("PhiUSIIL_Phishing_URL_Dataset.csv", payload.getvalue())
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    manifest = {
        "source_id": "phiusiil_uci_967",
        "record_count": 2,
        "raw_snapshot": {"relative_path": "raw/phi.zip", "sha256": digest},
    }
    (input_dir / "manifests" / "phi.json").write_text(json.dumps(manifest), encoding="utf-8")
    audit = {"datasets": {"phiusiil_uci_967": {"feature_inventory": groups}}}
    audit_path = tmp_path / "audit.json"
    audit_path.write_text(json.dumps(audit), encoding="utf-8")
    return input_dir, audit_path


def test_inventory_reads_exact_snapshot_and_accounts_for_56_columns(tmp_path):
    input_dir, audit = _fixture(tmp_path)
    result = module.build_inventory(input_dir, audit, tmp_path / "out")
    assert result["source_column_count"] == 56
    assert result["source_record_count"] == 2
    assert result["production_enabled"] is False
    assert result["production_url_only_allowlist"] == []
    with (tmp_path / "out" / "feature_inventory.csv").open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 56
    assert all(row["null_count"] == "0" for row in rows)


def test_inventory_rejects_snapshot_hash_mismatch(tmp_path):
    input_dir, audit = _fixture(tmp_path)
    manifest_path = input_dir / "manifests" / "phi.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["raw_snapshot"]["sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    try:
        module.build_inventory(input_dir, audit, tmp_path / "out")
    except ValueError as exc:
        assert "SHA-256 mismatch" in str(exc)
    else:
        raise AssertionError("snapshot hash mismatch must fail")


def test_inventory_rejects_header_and_classification_mismatch(tmp_path):
    input_dir, audit = _fixture(tmp_path)
    report = json.loads(audit.read_text(encoding="utf-8"))
    report["datasets"]["phiusiil_uci_967"]["feature_inventory"][
        "url_lexical_or_host_features"
    ].pop()
    audit.write_text(json.dumps(report), encoding="utf-8")
    try:
        module.build_inventory(input_dir, audit, tmp_path / "out")
    except ValueError as exc:
        assert "do not exactly match" in str(exc)
    else:
        raise AssertionError("classification/header mismatch must fail")
