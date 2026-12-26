"""Fail-closed tests for the Phase 2 governance acceptance validator."""
import importlib.util, json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location("phase2_governance",ROOT/"scripts/phase2_governance.py")
governance=importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(governance)

def baseline():
    return {"schema_version":"1.0.0","technical_audit_status":"PASS","gates":[
        {"gate_id":g,"status":s,"blockers":["External evidence not supplied"]}
        for g,s in [("independent_human_review","PENDING_EXTERNAL_REVIEW"),("legal_terms_approval","PENDING_LEGAL_APPROVAL"),("sms_campaign_leakage_review","PENDING_EXTERNAL_REVIEW"),("phiusiil_url_only_feature_approval","PENDING_EXTERNAL_REVIEW"),("protected_test_custodian_access","PENDING_OWNER_AUTHORIZATION")]]}

def test_register_requires_exactly_five_unique_gates(tmp_path):
    path=tmp_path/"register.json"; path.write_text(json.dumps(baseline()),encoding="utf-8")
    assert len(governance.load_register(path)["gates"])==5
    data=baseline(); data["gates"].append(data["gates"][0]); path.write_text(json.dumps(data),encoding="utf-8")
    try: governance.load_register(path)
    except ValueError as exc: assert "unique gate_id" in str(exc)
    else: raise AssertionError("duplicate gate IDs must fail")

def test_pending_external_gates_never_become_accepted():
    result=governance.validate(baseline())
    assert result["phase2_acceptance_status"]=="PHASE2_NOT_ACCEPTED"
    assert result["phase3_training_authorized"] is False
    assert len(result["outstanding_gates"])==5

def test_pass_without_approval_evidence_is_rejected(tmp_path):
    data=baseline(); data["gates"][0]["status"]="PASS"
    result=governance.validate(data,tmp_path)
    assert result["phase2_acceptance_status"]=="PHASE2_NOT_ACCEPTED"
    assert any("PASS requires" in e for e in result["validation_errors"])

def test_independent_review_requires_distinct_reviewers_and_adjudication(tmp_path):
    import hashlib
    evidence=tmp_path/"signed.json"; evidence.write_text("{}",encoding="utf-8")
    data=baseline(); gate=data["gates"][0]
    gate.update(status="PASS",evidence=[{"path":"signed.json","sha256":hashlib.sha256(b"{}").hexdigest()}],approved_by="owner",approved_at_utc="2026-12-26T12:00:00Z",approval_record="signed.json",reviewers=[{"reviewer_id":"same"},{"reviewer_id":"same"}],adjudication_record="signed.json")
    result=governance.validate(data,tmp_path)
    assert any("two distinct reviewer identities" in e for e in result["validation_errors"])

def test_evidence_path_cannot_escape_repository(tmp_path):
    import hashlib
    data=baseline(); gate=data["gates"][0]
    gate.update(status="PASS",evidence=[{"path":"../outside.json","sha256":hashlib.sha256(b"{}").hexdigest()}],approved_by="reviewer",approved_at_utc="2026-12-26T12:00:00Z",approval_record="outside.json",reviewers=[{"reviewer_id":"r1"},{"reviewer_id":"r2"}],adjudication_record="signed")
    result=governance.validate(data,tmp_path)
    assert any("escapes repository root" in e for e in result["validation_errors"])

def test_protected_test_requires_custodian_and_access_approval(tmp_path):
    data=baseline(); gate=data["gates"][-1]
    gate.update(status="PASS",evidence=[{"path":"missing.json","sha256":"a"*64}],approved_by="owner",approved_at_utc="2026-12-26T12:00:00Z",approval_record="missing.json")
    result=governance.validate(data,tmp_path)
    assert any("custodian appointment" in e for e in result["validation_errors"])
