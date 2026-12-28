"""Offline regression tests for Phase 2 UCI acquisition primitives."""

import io
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import phase2_acquire_uci as acquire  # noqa: E402


def _zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def test_sms_parser_preserves_publisher_labels_and_counts_records():
    payload = b"ham\tHello there\nspam\tClaim your prize now\nham\tThanks!\n"
    assert acquire.count_sms_records(payload) == 3


def test_sms_parser_rejects_unknown_labels_and_malformed_rows():
    try:
        acquire.count_sms_records(b"safe\tThis is not a publisher label\n")
    except ValueError as exc:
        assert "invalid SMS record" in str(exc)
    else:
        raise AssertionError("unknown publisher label was accepted")


def test_phiusiil_parser_requires_url_and_label_and_counts_rows():
    payload = (
        b"URL,Domain,label\nhttps://example.org,example.org,1\nhttps://bad.invalid,bad.invalid,0\n"
    )
    count, columns = acquire.count_phiusiil_records(payload)
    assert count == 2
    assert columns == ["URL", "Domain", "label"]


def test_phiusiil_parser_rejects_missing_required_columns():
    try:
        acquire.count_phiusiil_records(b"URL,Domain\nhttps://example.org,example.org\n")
    except ValueError as exc:
        assert "missing URL/label" in str(exc)
    else:
        raise AssertionError("missing label column was accepted")


def test_sms_archive_integrity_and_member_validation():
    payload = _zip({"SMSSpamCollection": "ham\tHello\nspam\tPrize\n"})
    count, details = acquire.parse_archive("uci_sms_spam_228", payload)
    assert count == 2
    assert details["data_member"] == "SMSSpamCollection"


def test_phiusiil_archive_integrity_and_member_validation():
    payload = _zip(
        {
            "PhiUSIIL_Phishing_URL_Dataset.csv": "URL,Domain,label\nhttps://example.org,example.org,1\n"
        }
    )
    count, details = acquire.parse_archive("phiusiil_uci_967", payload)
    assert count == 1
    assert "URL" in details["columns"]


def test_archive_path_traversal_is_rejected():
    payload = _zip({"../escape.txt": "no"})
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        try:
            acquire.safe_members(archive)
        except ValueError as exc:
            assert "unsafe ZIP member path" in str(exc)
        else:
            raise AssertionError("path traversal member was accepted")


def test_sha256_is_stable_and_lowercase_hex():
    digest = acquire.sha256_bytes(b"Digital Kavach")
    assert len(digest) == 64
    assert digest == digest.lower()
    assert digest == acquire.sha256_bytes(b"Digital Kavach")


def test_dataset_semantics_do_not_equate_spam_with_fraud():
    assert (
        "not equivalent to scam or fraud" in acquire.SOURCES["uci_sms_spam_228"]["label_semantics"]
    )
    assert (
        "1=legitimate URL, 0=phishing URL" in acquire.SOURCES["phiusiil_uci_967"]["label_semantics"]
    )
