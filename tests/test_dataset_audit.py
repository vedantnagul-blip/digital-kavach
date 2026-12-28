"""Tests for the offline dataset audit."""

import csv
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "audit_datasets", ROOT / "scripts" / "audit_datasets.py"
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


def _write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def test_audit_counts_labels_languages_and_duplicate_rows(tmp_path):
    path = tmp_path / "synthetic" / "messages.csv"
    _write_csv(
        path,
        [
            {"text": "KYC now", "label": "scam", "language": "en", "pattern_id": "KYC-1"},
            {"text": "केवाईसी अभी", "label": "scam", "language": "hi", "pattern_id": "KYC-1"},
            {"text": "KYC now", "label": "scam", "language": "en", "pattern_id": "KYC-1"},
        ],
    )
    result = audit.audit_csv(path)
    assert result["rows"] == 3
    assert result["label_counts"] == {"scam": 3}
    assert result["language_counts"] == {"en": 2, "hi": 1}
    assert result["pattern_or_domain_group_count"] == 1
    assert result["pattern_or_domain_group_size_summary"] == {
        "min": 3,
        "median": 3,
        "max": 3,
        "singleton_groups": 0,
        "multi_row_groups": 1,
    }
    assert "pattern_or_domain_group_sizes" not in result
    assert result["exact_duplicate_rows"] == 1
    assert result["duplicate_normalized_record_rows"] == 1
    assert result["status"] == "ok"


def test_audit_flags_missing_text_and_invalid_labels(tmp_path):
    path = tmp_path / "synthetic" / "bad.csv"
    _write_csv(
        path,
        [
            {"text": "", "label": "unknown", "language": "en"},
            {"text": "valid text", "label": "", "language": "hi"},
        ],
    )
    result = audit.audit_csv(path)
    assert result["empty_record_rows"] == 1
    assert result["missing_label_rows"] == 1
    assert result["invalid_label_rows"] == 1
    assert result["status"] == "review_required"


def test_build_audit_detects_exact_holdout_overlap(tmp_path):
    synthetic = tmp_path / "synthetic"
    _write_csv(
        synthetic / "indian_scam_messages.csv",
        [
            {"text": "same message", "label": "scam", "language": "en", "pattern_id": "A"},
        ],
    )
    _write_csv(
        synthetic / "indian_holdout_eval.csv",
        [
            {"text": " same   message ", "label": "scam", "language": "en", "pattern_id": ""},
        ],
    )
    result = audit.build_audit(tmp_path)
    assert result["holdout_overlap"]["checked"] is True
    assert result["holdout_overlap"]["exact_text_overlap_rows"] == 1
    assert result["status"] == "review_required"


def test_audit_supports_url_datasets_without_language_column(tmp_path):
    path = tmp_path / "processed" / "url_dataset.csv"
    _write_csv(
        path,
        [
            {"url": "https://bank.example/login", "label": "1", "domain_group": "bank.example"},
            {"url": "https://shop.example/", "label": "0", "domain_group": "shop.example"},
        ],
    )
    result = audit.audit_csv(path)
    assert result["record_field"] == "url"
    assert result["label_counts"] == {"0": 1, "1": 1}
    assert result["language_counts"] == {"unknown": 2}
    assert result["status"] == "ok"


def test_url_audit_preserves_case_sensitive_path_differences(tmp_path):
    path = tmp_path / "processed" / "urls.csv"
    _write_csv(
        path,
        [
            {"url": "https://example.com/Login", "label": "0", "domain_group": "example.com"},
            {"url": "https://example.com/login", "label": "0", "domain_group": "example.com"},
        ],
    )
    result = audit.audit_csv(path)
    assert result["duplicate_normalized_record_rows"] == 0


def test_build_audit_includes_hard_negative_file_in_holdout_overlap_check(tmp_path):
    synthetic = tmp_path / "synthetic"
    _write_csv(
        synthetic / "indian_scam_messages.csv",
        [
            {"text": "training scam text", "label": "scam", "language": "en", "pattern_id": "A"},
        ],
    )
    _write_csv(
        synthetic / "indian_hard_negatives.csv",
        [
            {
                "text": "legitimate banking hard negative",
                "label": "safe",
                "language": "en",
                "pattern_id": "HN-1",
            },
        ],
    )
    _write_csv(
        synthetic / "indian_holdout_eval.csv",
        [
            {
                "text": "legitimate banking hard negative",
                "label": "safe",
                "language": "en",
                "pattern_id": "",
            },
        ],
    )

    result = audit.build_audit(tmp_path)

    assert result["holdout_overlap"]["exact_text_overlap_rows"] == 1
    assert "indian_hard_negatives.csv" in result["holdout_overlap"]["training_files_checked"]
    assert result["status"] == "review_required"
