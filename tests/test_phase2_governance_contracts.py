"""Regression checks for Phase 2 governance artifacts.

These tests ensure the repository never silently upgrades a quarantined
source into an acquired/approved dataset and keeps the governance contracts
parseable. They do not certify legal rights or dataset quality.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHASE2 = ROOT / "docs" / "PHASE_2"


def _json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_phase2_governance_schemas_and_template_are_valid_json():
    acquisition_schema = _json(PHASE2 / "schemas" / "acquisition_manifest.schema.json")
    row_schema = _json(PHASE2 / "schemas" / "row_provenance.schema.json")
    template = _json(PHASE2 / "templates" / "acquisition_manifest.template.json")

    assert acquisition_schema["$schema"].endswith("/draft/2020-12/schema")
    assert row_schema["$schema"].endswith("/draft/2020-12/schema")
    assert "raw_snapshot" in acquisition_schema["required"]
    assert "raw_sha256" in row_schema["required"]
    assert template["status"] == "pending_review"
    assert template["retention"]["class"] == "quarantine"
    assert any("TEMPLATE ONLY" in warning for warning in template["warnings"])


def test_source_catalog_fails_closed_for_restricted_sources():
    catalog = _json(PHASE2 / "source_catalog.json")
    by_id = {item["source_id"]: item for item in catalog["sources"]}

    assert by_id["phiusiil_uci_967"]["disposition"] == "approved_for_controlled_acquisition"
    assert by_id["uci_sms_spam_228"]["disposition"] == "approved_for_controlled_acquisition"
    assert by_id["openphish_community"]["disposition"] == "quarantine"
    assert by_id["urlhaus"]["disposition"] == "quarantine"
    assert by_id["enron_email"]["disposition"] == "quarantine"
    assert by_id["spamassassin_public_corpus"]["disposition"] == "quarantine"
    assert by_id["phiusiil_uci_967"]["acquisition_performed_in_phase2"] is True
    assert by_id["uci_sms_spam_228"]["acquisition_performed_in_phase2"] is True
    assert all(
        item["acquisition_performed_in_phase2"] is False
        for source_id, item in by_id.items()
        if source_id not in {"phiusiil_uci_967", "uci_sms_spam_228"}
    )
    assert (
        by_id["phiusiil_uci_967"]["acquisition_status"]
        == "acquired_unvalidated_external_review_pending"
    )
    assert (
        by_id["uci_sms_spam_228"]["acquisition_status"]
        == "acquired_unvalidated_external_review_pending"
    )


def test_source_catalog_does_not_treat_reputation_or_advisories_as_labels():
    catalog = _json(PHASE2 / "source_catalog.json")
    by_id = {item["source_id"]: item for item in catalog["sources"]}

    assert by_id["tranco"]["disposition"] == "not_ground_truth"
    assert by_id["i4c_ncrp_advisories"]["disposition"] == "reference_only"
    assert "not labelled" in by_id["i4c_ncrp_advisories"]["label_semantics"]


def test_phase2_policy_documents_preserve_phase_boundary():
    quality = (PHASE2 / "DATASET_QUALITY_AND_LEAKAGE_PROTOCOL.md").read_text(encoding="utf-8")
    protected = (PHASE2 / "PROTECTED_TEST_SET_POLICY.md").read_text(encoding="utf-8")
    acquisition = (PHASE2 / "ACQUISITION_AND_PROVENANCE_POLICY.md").read_text(encoding="utf-8")

    assert "test partition has been used for tuning" in quality
    assert "must not be used to choose features" in protected
    assert "unknown mandatory permission is quarantined" in acquisition
