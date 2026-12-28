"""Fail-closed URL-only feature contract tests; no feature extractor is enabled."""

import importlib.util
import socket
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "phase2_governance", ROOT / "scripts/phase2_governance.py"
)
governance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(governance)


def test_empty_allowlist_prevents_any_model_facing_feature_extraction():
    allowlist = {"production_enabled": False, "approved_features": []}
    try:
        governance.validate_feature_columns(["URL"], allowlist)
    except ValueError as exc:
        assert "disabled" in str(exc)
    else:
        raise AssertionError("empty allowlist must block model-facing feature use")


def test_unapproved_feature_and_target_are_rejected():
    allowlist = {
        "production_enabled": True,
        "approved_features": ["URL"],
        "reviewer_approval": "review-id",
        "source_snapshot_sha256": "a" * 64,
    }
    try:
        governance.validate_feature_columns(["URL", "label"], allowlist)
    except ValueError as exc:
        assert "prohibited" in str(exc)
    else:
        raise AssertionError("target feature must be rejected")


def test_schema_order_must_match_exactly():
    allowlist = {
        "production_enabled": True,
        "approved_features": ["URL", "URLLength"],
        "reviewer_approval": "review-id",
        "source_snapshot_sha256": "a" * 64,
    }
    try:
        governance.validate_feature_columns(["URLLength", "URL"], allowlist)
    except ValueError as exc:
        assert "exactly match" in str(exc)
    else:
        raise AssertionError("different feature order must be rejected")


def test_feature_gate_does_not_make_network_or_dns_calls(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network/DNS access is forbidden in the URL-only feature contract")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    allowlist = {"production_enabled": False, "approved_features": []}
    try:
        governance.validate_feature_columns(["URL"], allowlist)
    except ValueError:
        pass


def test_malformed_feature_schema_fails_safely():
    try:
        governance.validate_feature_columns(
            "URL", {"production_enabled": False, "approved_features": []}
        )
    except TypeError:
        pass
    else:
        raise AssertionError("malformed feature schema must fail")
