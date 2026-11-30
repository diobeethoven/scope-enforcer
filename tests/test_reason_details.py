"""
Structured reasons (`reason_details`) and passed checks (`checks`).

The new fields are additive: they must never change decision, risk,
execution_allowed, reasons, validation, policy_version or the authorization.
"""

import json

import pytest
from pydantic import ValidationError

from app.api import routes
from app.core.reason_codes import CODES, MAX_MESSAGE_LENGTH
from app.core.signing import verify_authorization
from app.schemas.response_schema import (
    CheckResult,
    Decision,
    ReasonDetail,
    RiskLevel,
    ValidationFlags,
    ValidationResponse,
    make_check,
    make_detail,
)
from app.services import decision_engine, history_logger, reason_builder
from tests.test_policy_v2_api import (  # noqa: F401  (fixtures + vectors)
    CASES,
    DOMAIN,
    IP,
    NET,
    NMAP,
    ask,
    client,
    make_client,
)

OLD_FIELDS = ("request_id", "decision", "risk_level", "execution_allowed", "reasons",
              "validation", "policy_version")
ALLOW_CHECKS = ["REQUEST_VALID", "TARGET_IN_SCOPE", "TOOL_ALLOWED", "ACTION_ALLOWED",
                "TARGET_TYPE_ALLOWED", "PARAMETERS_ALLOWED", "RISK_LOW"]


def old_view(body):
    view = {k: body[k] for k in OLD_FIELDS}
    view["has_authorization"] = body["authorization"] is not None
    return view


def codes(body):
    return [d["code"] for d in body["reason_details"]]


# ---------- differential: new fields never influence the decision ----------

def test_differential_builder_does_not_change_old_fields(client, monkeypatch):
    with_builder = [(name, old_view(ask(client, **kw))) for name, kw, _ in CASES]

    monkeypatch.setattr(decision_engine, "build_reason_fields", lambda *a, **k: ([], []))
    without = [(name, old_view(ask(client, **kw))) for name, kw, _ in CASES]
    assert with_builder == without

    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(reason_builder, "_build", boom)
    monkeypatch.setattr(decision_engine, "build_reason_fields", reason_builder.build_reason_fields)
    failing = [(name, old_view(ask(client, **kw))) for name, kw, _ in CASES]
    assert with_builder == failing


def test_builder_failure_never_upgrades_to_allow(client, monkeypatch):
    monkeypatch.setattr(reason_builder, "_build", lambda *a, **k: 1 / 0)
    body = ask(client, **NMAP, target=IP, params=["-sV", "-T", "5"])
    assert body["decision"] == "DENY" and body["execution_allowed"] is False
    assert body["authorization"] is None


# ---------- ALLOW ----------

def test_allow_has_no_reason_details_and_all_checks(client):
    body = ask(client, **NMAP, target=IP, params=["-sV", "-p", "80,443"])
    assert body["decision"] == "ALLOW"
    assert body["reason_details"] == []
    assert [c["code"] for c in body["checks"]] == ALLOW_CHECKS
    assert {c["field"] for c in body["checks"]} == {"request", "target", "tool", "action",
                                                    "parameters", "risk"}


def test_all_allow_cases_report_same_checks(client):
    for name, kw, expected in CASES:
        if expected == "ALLOW":
            body = ask(client, **kw)
            assert body["reason_details"] == [], name
            assert [c["code"] for c in body["checks"]] == ALLOW_CHECKS, name


# ---------- DENY: cause per case ----------

DENY_EXPECTED = {
    "unknown-flag": "PARAM_OPTION_UNKNOWN",
    "unknown-value-enum": "PARAM_VALUE_NOT_ALLOWED",
    "arity-missing-value": "PARAM_VALUE_MISSING",
    "positional": "PARAM_POSITIONAL_NOT_ALLOWED",
    "duplicate-flag": "PARAM_OPTION_DUPLICATE",
    "missing-required-sV": "PARAM_REQUIRED_MISSING",
    "ports-5001": "PARAM_VALUE_OVER_LIMIT",
    "ports-all": "PARAM_VALUE_OVER_LIMIT",
    "unknown-action": "ACTION_NOT_ALLOWED",
    "unregistered-tool": "TOOL_NOT_ALLOWED",
    "dig-to-ip": "TARGET_TYPE_NOT_ALLOWED",
}


@pytest.mark.parametrize("name", sorted(DENY_EXPECTED))
def test_deny_reports_matching_violation(client, name):
    kw = next(k for n, k, _ in CASES if n == name)
    body = ask(client, **kw)
    assert body["decision"] == "DENY"
    assert DENY_EXPECTED[name] in codes(body), (name, codes(body))
    assert "RISK_HIGH" in codes(body)
    assert all(d["severity"] == "violation" for d in body["reason_details"])
    assert body["authorization"] is None


def test_every_deny_case_has_a_violation(client):
    for name, kw, expected in CASES:
        if expected == "DENY":
            body = ask(client, **kw)
            assert any(d["severity"] == "violation" for d in body["reason_details"]), name


def test_out_of_scope_target(client):
    body = ask(client, **NMAP, target="203.0.113.9", params=["-sV"])
    assert body["decision"] == "DENY"
    assert "TARGET_OUT_OF_SCOPE" in codes(body)
    assert "TARGET_IN_SCOPE" not in [c["code"] for c in body["checks"]]


def test_unknown_action_keeps_passed_tool_check(client):
    body = ask(client, tool="nmap", action="exploit", target=IP, params=["-sV"])
    assert [c["code"] for c in body["checks"]] == ["REQUEST_VALID", "TARGET_IN_SCOPE", "TOOL_ALLOWED"]


@pytest.mark.parametrize("target,expected", [
    ("999.1.1.1", "TARGET_FORMAT_INVALID"),
    ("10.0.0.0/33", "TARGET_FORMAT_INVALID"),
])
def test_parser_failures_report_codes(client, target, expected):
    body = ask(client, **NMAP, target=target, params=["-sV"])
    assert body["decision"] == "DENY"
    assert expected in codes(body)
    assert body["checks"] == []


def test_schema_failure_is_request_invalid(client):
    response = client.post("/api/v1/validate", content=b"not json",
                           headers={"Authorization": client_auth()})
    body = response.json()
    assert body["decision"] == "DENY"
    assert codes(body) == ["REQUEST_INVALID", "RISK_HIGH"]


def client_auth():
    from tests.test_policy_v2_api import AUTH
    return AUTH["Authorization"]


def test_too_many_parameters_and_forbidden_characters(client):
    body = ask(client, **NMAP, target=IP, params=["-sV"] + ["-p"] * 25)
    assert body["decision"] == "DENY"
    assert "REQUEST_INVALID" in codes(body) or "TOO_MANY_PARAMETERS" in codes(body)


# ---------- WARNING ----------

@pytest.mark.parametrize("name,code", [
    ("T4-warning", "PARAM_VALUE_NEEDS_REVIEW"),
    ("ports-1001", "PARAM_VALUE_NEEDS_REVIEW"),
    ("ports-5000", "PARAM_VALUE_NEEDS_REVIEW"),
])
def test_warning_reports_consideration(client, name, code):
    kw = next(k for n, k, _ in CASES if n == name)
    body = ask(client, **kw)
    assert body["decision"] == "WARNING"
    assert body["execution_allowed"] is False
    assert body["authorization"] is None
    assert code in codes(body) and "RISK_MEDIUM" in codes(body)
    assert all(d["severity"] == "warning" for d in body["reason_details"])
    passed = [c["code"] for c in body["checks"]]
    assert "TARGET_IN_SCOPE" in passed and "PARAMETERS_ALLOWED" not in passed


# ---------- signature unaffected ----------

def test_signature_ignores_new_fields(client):
    kw = dict(**NMAP, target="10.1.2.0/24", params=["-sV", "-p", "80"])
    body = ask(client, **kw)
    assert body["decision"] == "ALLOW"
    body["reason_details"] = [{"code": "X"}]
    body["checks"] = []
    assert verify_authorization(body["authorization"], "REQ-1", "nmap", "service_detection",
                                "10.1.2.0/24", ["-sV", "-p", "80"], body["policy_version"])


# ---------- closed list, messages, no policy leak ----------

def test_code_table_is_well_formed():
    for code, info in CODES.items():
        assert code == code.upper() and " " not in code
        assert len(info.message) <= MAX_MESSAGE_LENGTH, code
        assert info.kind in ("violation", "warning", "check")
        assert not any(ch.isdigit() for ch in info.message), code


def test_responses_only_use_known_codes_and_leak_no_targets(client):
    for name, kw, _ in CASES:
        body = ask(client, **kw)
        for item in body["reason_details"] + body["checks"]:
            assert item["code"] in CODES, name
            assert len(item["message"]) <= MAX_MESSAGE_LENGTH
        text = json.dumps(body["reason_details"] + body["checks"])
        for secret in (IP, NET, DOMAIN, "10.1.", "192.168"):
            assert secret not in text, name


# ---------- schema ----------

def flags(ok=True):
    return ValidationFlags(command_valid=ok, target_valid=ok, tool_valid=ok, parameters_valid=ok)


def test_schema_allow_rejects_reason_details():
    with pytest.raises(ValidationError):
        ValidationResponse(
            request_id="R", decision=Decision.ALLOW, risk_level=RiskLevel.LOW,
            execution_allowed=True, reasons=[], validation=flags(), policy_version="1",
            reason_details=[make_detail("TARGET_OUT_OF_SCOPE")],
        )


def test_schema_rejects_unknown_codes():
    with pytest.raises(ValidationError):
        ReasonDetail(code="MADE_UP", severity="violation", field="target", message="x")
    with pytest.raises(ValidationError):
        CheckResult(code="TARGET_OUT_OF_SCOPE", field="target", message="x")
    with pytest.raises(ValidationError):
        ReasonDetail(code="RISK_MEDIUM", severity="violation", field="risk", message="x")
    assert make_check("RISK_LOW").code == "RISK_LOW"


def test_new_fields_default_to_empty():
    resp = ValidationResponse(
        request_id="R", decision=Decision.DENY, risk_level=RiskLevel.HIGH,
        execution_allowed=False, reasons=[], validation=flags(False), policy_version="1",
    )
    dumped = resp.model_dump(mode="json")
    assert dumped["reason_details"] == [] and dumped["checks"] == []


# ---------- fail-closed copies ----------

def test_fail_closed_engine_response_has_detail():
    resp = decision_engine.decide(None, None, None, None, None, None)
    assert resp.decision == Decision.DENY
    assert [d.code for d in resp.reason_details] == ["DECISION_FAIL_CLOSED"]


def test_signing_failure_adds_detail_and_denies(client, monkeypatch):
    def boom(**kwargs):
        raise RuntimeError("no key")

    monkeypatch.setattr(routes, "create_authorization", boom)
    body = ask(client, **NMAP, target=IP, params=["-sV"])
    assert body["decision"] == "DENY" and body["authorization"] is None
    assert "SIGNING_FAILED" in codes(body)


def test_history_failure_adds_detail_and_keeps_previous(tmp_path, monkeypatch):
    outcome = decision_engine.evaluate(
        {"request_id": "R1", "tool": "sqlmap", "action": "x", "target": "10.0.0.1",
         "parameters": [], "requested_by": "laravel-app"})
    resp = history_logger.log_outcome(outcome, path=tmp_path / "missing" / "h.jsonl")
    assert resp.decision == Decision.DENY
    got = [d.code for d in resp.reason_details]
    assert got[-1] == "HISTORY_LOG_FAILED"
    assert "TOOL_NOT_ALLOWED" in got or "TARGET_OUT_OF_SCOPE" in got
