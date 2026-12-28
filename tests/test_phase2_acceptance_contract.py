"""Regression tests for Phase 2 technical acceptance-gate semantics."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import phase2_audit_acquired as audit  # noqa: E402


def test_group_disjoint_accepts_groups_confined_to_one_partition():
    audit.assert_group_disjoint(
        {
            "message:a": {"train"},
            "message:b": {"validation"},
            "message:c": {"protected_test"},
        },
        "sms",
    )


def test_group_disjoint_rejects_cross_partition_leakage():
    try:
        audit.assert_group_disjoint({"domain:example.com": {"train", "protected_test"}}, "urls")
    except ValueError as exc:
        assert "cross split boundaries" in str(exc)
    else:
        raise AssertionError("cross-partition group leakage must fail the audit")


def test_sms_label_mapping_never_claims_fraud_or_safe_ground_truth():
    assert audit.map_sms_label("ham") == "unknown"
    assert audit.map_sms_label("spam") == "spam_message"


def test_phiusiil_label_mapping_keeps_benign_control_unverified():
    assert audit.map_phiusiil_label("0") == "phishing_url"
    assert audit.map_phiusiil_label("1") == "benign_url_control_unverified"


def test_review_sms_excerpt_redacts_contact_and_long_number_values():
    excerpt = audit.redact_review_sms(
        "Contact me at person@example.com or +91 98765 43210. OTP 123456."
    )
    assert "person@example.com" not in excerpt
    assert "98765 43210" not in excerpt
    assert "123456" not in excerpt
    assert "[EMAIL REDACTED]" in excerpt
    assert "[PHONE REDACTED]" in excerpt
    assert "[OTP REDACTED]" in excerpt


def test_review_url_is_defanged_and_query_fragment_are_removed():
    excerpt = audit.defang_review_url("https://login.example.com/verify?id=secret#token")
    assert excerpt.startswith("hxxps://")
    assert "example[.]com" in excerpt
    assert "secret" not in excerpt
    assert "token" not in excerpt
    assert "https://" not in excerpt


def test_provenance_writer_never_persists_reviewer_excerpt(tmp_path):
    path = tmp_path / "row_provenance.jsonl"
    audit.write_provenance(
        [{"record_id": "row:1", "review_material": "private excerpt", "split": "train"}],
        path,
    )
    stored = path.read_text(encoding="utf-8")
    assert "private excerpt" not in stored
    assert "review_material" not in stored
    assert '"record_id": "row:1"' in stored


def test_blind_review_package_excludes_protected_test_and_publisher_labels(tmp_path):
    records = [
        {
            "record_id": "row:train",
            "source_record_locator": "source:1",
            "source_row_sha256": "a" * 64,
            "original_label": "spam",
            "normalized_label": "spam_message",
            "split": "train",
            "review_material": "redacted message",
        },
        {
            "record_id": "row:validation",
            "source_record_locator": "source:2",
            "source_row_sha256": "b" * 64,
            "original_label": "ham",
            "normalized_label": "unknown",
            "split": "validation",
            "review_material": "another message",
        },
        {
            "record_id": "row:protected",
            "source_record_locator": "source:3",
            "source_row_sha256": "c" * 64,
            "original_label": "spam",
            "normalized_label": "spam_message",
            "split": "protected_test",
            "review_material": "must not be exposed",
        },
    ]
    relative = audit.write_review_sample("test_dataset", records, tmp_path)
    import json

    package = json.loads((tmp_path / relative).read_text(encoding="utf-8"))
    assert package["sample_size"] == 2
    assert all("protected" not in item["record_id"] for item in package["samples"])
    assert all(
        "original_label" not in item and "normalized_label" not in item
        for item in package["samples"]
    )
    assert all(item["review_material"] != "must not be exposed" for item in package["samples"])


def test_blind_review_sample_is_stratified_and_never_includes_protected_rows(tmp_path):
    records = []
    for label in ("ham", "spam"):
        for index in range(30):
            records.append(
                {
                    "record_id": f"{label}:{index}",
                    "source_record_locator": f"source:{label}:{index}",
                    "source_row_sha256": (str(index % 10) * 64),
                    "original_label": label,
                    "normalized_label": "hidden",
                    "split": "train" if label == "ham" else "validation",
                    "review_material": f"redacted {label} sample",
                }
            )
    for index in range(30):
        records.append(
            {
                "record_id": f"protected:{index}",
                "source_record_locator": f"protected:{index}",
                "source_row_sha256": "f" * 64,
                "original_label": "spam",
                "normalized_label": "hidden",
                "split": "protected_test",
                "review_material": "protected sample",
            }
        )
    import json

    relative = audit.write_review_sample("stratified_dataset", records, tmp_path)
    package = json.loads((tmp_path / relative).read_text(encoding="utf-8"))
    assert package["sample_size"] == 50
    assert sum("redacted ham" in row["review_material"] for row in package["samples"]) == 25
    assert sum("redacted spam" in row["review_material"] for row in package["samples"]) == 25
    assert all(not row["record_id"].startswith("protected:") for row in package["samples"])
    assert all("original_label" not in row for row in package["samples"])
