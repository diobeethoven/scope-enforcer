import json

import pytest

from app.core.config import get_settings
from app.core.policy import ScopePolicy, get_policy
from app.schemas.response_schema import Decision, RiskLevel, ValidationResponse
from app.services import decision_engine
from app.services.command_parser import parse_command
from app.services.decision_engine import (
    UNKNOWN_POLICY_VERSION,
    UNKNOWN_REQUEST_ID,
    decide,
    evaluate,
)
from app.services.parameter_validator import validate_parameters
from app.services.risk_assessment import RiskAssessmentResult, assess_risk
from app.services.target_validator import validate_target
from app.services.tool_validator import validate_tool

ALLOW, WARNING, DENY = Decision.ALLOW, Decision.WARNING, Decision.DENY
LOW, MEDIUM, HIGH = RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH

BASE = {
    "request_id": "REQ-001",
    "tool": "nmap",
    "action": "service_detection",
    "target": "192.168.100.50",
    "parameters": ["-sV"],
    "requested_by": "laravel-app",
}


def ev(policy=None, **override):
    return evaluate({**BASE, **override}, policy).response


def make_policy(mutate):
    data = json.loads(get_settings().scope_rules_path.read_text(encoding="utf-8"))
    mutate(data)
    return ScopePolicy.model_validate(data)


def flags(resp):
    v = resp.validation
    return (v.command_valid, v.target_valid, v.tool_valid, v.parameters_valid)


def joined(resp):
    return " ".join(resp.reasons)


def pieces(**override):
    policy = get_policy()
    parse = parse_command({**BASE, **override}, policy.global_rules)
    command = parse.command
    target = validate_target(command, policy)
    tool = validate_tool(command, policy)
    params = validate_parameters(command, tool.profile) if tool.valid else None
    return parse, target, tool, params, policy


# ---------- ALLOW ----------

def test_all_checks_pass_allows():
    resp = ev()
    assert resp.decision == ALLOW
    assert resp.risk_level == LOW
    assert resp.execution_allowed is True
    assert resp.reasons == []
    assert flags(resp) == (True, True, True, True)
    assert resp.request_id == "REQ-001"
    assert resp.policy_version == get_policy().policy_version


# ---------- aturan 2 sampai 4: DENY ----------

def test_target_failure_denies():
    resp = ev(target="192.168.100.51")
    assert resp.decision == DENY
    assert resp.risk_level == HIGH
    assert resp.execution_allowed is False
    assert flags(resp) == (True, False, True, True)
    assert "target:" in joined(resp)


def test_tool_failure_denies():
    resp = ev(tool="hydra", action="connect")
    assert resp.decision == DENY
    assert resp.execution_allowed is False
    assert flags(resp) == (True, True, False, False)
    assert "tool:" in joined(resp)


def test_action_failure_denies():
    resp = ev(action="port_scan")
    assert resp.decision == DENY
    assert flags(resp) == (True, True, False, False)
    assert "action:" in joined(resp)


def test_target_type_mismatch_denies():
    resp = ev(target="192.168.100.0/24")
    assert resp.decision == DENY
    assert flags(resp) == (True, False, False, False)


def test_parameter_failure_denies():
    resp = ev(parameters=["-sV", "-iR"])
    assert resp.decision == DENY
    assert resp.risk_level == HIGH
    assert resp.execution_allowed is False
    assert flags(resp) == (True, True, True, False)


# ---------- aturan 5: WARNING ----------

@pytest.mark.parametrize("params", [["-sV", "-T", "4"], ["-sV", "-p", "1-50"]])
def test_warning_parameter_gives_warning(params):
    resp = ev(parameters=params)
    assert resp.decision == WARNING
    assert resp.risk_level == MEDIUM
    assert resp.execution_allowed is False
    assert flags(resp) == (True, True, True, True)
    assert resp.reasons


# ---------- aturan 6 dan 7: risk ----------

def test_medium_risk_from_policy_gives_warning():
    policy = make_policy(lambda d: d["allowed_tools"]["nmap"]["actions"]["service_detection"].update(base_risk="MEDIUM"))
    resp = ev(policy)
    assert resp.decision == WARNING
    assert resp.risk_level == MEDIUM
    assert resp.execution_allowed is False
    assert flags(resp) == (True, True, True, True)
    assert "risk:" in joined(resp)


def test_high_risk_from_policy_gives_deny():
    policy = make_policy(lambda d: d["allowed_tools"]["nmap"]["actions"]["service_detection"].update(base_risk="HIGH"))
    resp = ev(policy)
    assert resp.decision == DENY
    assert resp.risk_level == HIGH
    assert resp.execution_allowed is False
    assert flags(resp) == (True, True, True, True)   # semua lolos, tetapi risiko menolak


def test_stricter_policy_low_to_warning():
    policy = make_policy(lambda d: d["risk_policy"].update(LOW="WARNING"))
    resp = ev(policy)
    assert resp.decision == WARNING
    assert resp.risk_level == LOW
    assert resp.execution_allowed is False
    assert "risk:" in joined(resp)


def test_stricter_policy_low_to_deny():
    policy = make_policy(lambda d: d["risk_policy"].update(LOW="DENY"))
    resp = ev(policy)
    assert resp.decision == DENY
    assert resp.execution_allowed is False


# ---------- aturan 1: struktur tidak valid ----------

@pytest.mark.parametrize("override", [
    {"parameters": "nmap -sV 192.168.100.50"},
    {"tool": ""},
    {"target": "192.168.100.50;id"},
], ids=["params-string", "tool-kosong", "target-shell"])
def test_invalid_structure_denies(override):
    resp = ev(**override)
    assert resp.decision == DENY
    assert resp.risk_level == HIGH
    assert resp.execution_allowed is False
    assert flags(resp) == (False, False, False, False)
    assert resp.reasons


def test_request_id_kept_for_invalid_structure_when_safe():
    assert ev(parameters="bad").request_id == "REQ-001"


def test_unsafe_request_id_not_echoed():
    resp = evaluate({**BASE, "request_id": "x; rm -rf /", "parameters": "bad"}).response
    assert resp.request_id == UNKNOWN_REQUEST_ID
    assert resp.decision == DENY


@pytest.mark.parametrize("payload", [None, "nmap -sV 192.168.100.50", [], 123, {}],
                         ids=["none", "string", "list", "angka", "dict-kosong"])
def test_non_object_input_denied(payload):
    resp = evaluate(payload).response
    assert resp.decision == DENY
    assert resp.request_id == UNKNOWN_REQUEST_ID
    assert resp.execution_allowed is False
    assert flags(resp) == (False, False, False, False)


# ---------- invarian: execution_allowed hanya pada ALLOW ----------

VARIANTS = [
    {},
    {"target": "10.0.0.1"},
    {"tool": "hydra"},
    {"parameters": ["-iR"]},
    {"parameters": ["-sV", "-T", "4"]},
    {"parameters": ["-sV", "-p", "1-50"]},
    {"parameters": ["-sV", "-p", "1-500"]},
    {"parameters": "x"},
    {"action": "port_scan"},
    {"target": "192.168.100.0/24"},
    {"parameters": []},
    {"parameters": ["-sV", "-sV"]},
    {"requested_by": ""},
    {"tool": "whois", "action": "domain_lookup", "target": "example.com", "parameters": []},
]


@pytest.mark.parametrize("variant", VARIANTS)
def test_execution_allowed_only_when_allow(variant):
    resp = ev(**variant)
    assert resp.execution_allowed == (resp.decision == ALLOW)
    if variant == {}:
        assert resp.decision == ALLOW
    else:
        assert resp.decision != ALLOW
        assert resp.execution_allowed is False


def test_whois_out_of_scope_domain_denied():
    resp = ev(tool="whois", action="domain_lookup", target="example.com", parameters=[])
    assert resp.decision == DENY
    assert flags(resp) == (True, False, True, True)


def test_denial_is_stable_on_repeat():
    first = ev(parameters=["-sV", "-iR"])
    for _ in range(5):
        again = ev(parameters=["-sV", "-iR"])
        assert again == first
        assert again.decision == DENY
        assert again.execution_allowed is False


# ---------- fail-closed ----------

def test_policy_unavailable_denied(monkeypatch):
    def boom():
        raise RuntimeError("policy rusak")
    monkeypatch.setattr(decision_engine, "get_policy", boom)
    resp = evaluate(BASE).response
    assert resp.decision == DENY
    assert resp.risk_level == HIGH
    assert resp.execution_allowed is False
    assert resp.policy_version == UNKNOWN_POLICY_VERSION
    assert resp.request_id == "REQ-001"


def test_internal_error_in_pipeline_denied(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("kesalahan internal")
    monkeypatch.setattr(decision_engine, "parse_command", boom)
    outcome = evaluate(BASE)
    assert outcome.response.decision == DENY
    assert outcome.response.execution_allowed is False
    assert outcome.command is None


def test_decide_garbage_denied():
    resp = decide(None, None, None, None, None, None)
    assert resp.decision == DENY
    assert resp.risk_level == HIGH
    assert resp.execution_allowed is False
    assert resp.request_id == UNKNOWN_REQUEST_ID


def test_decide_missing_parameter_result_denied():
    parse, target, tool, _, policy = pieces()
    risk = assess_risk(parse, target, tool, None, policy)
    resp = decide(parse, target, tool, None, risk, policy)
    assert resp.decision == DENY
    assert flags(resp) == (True, True, True, False)


def test_decide_risk_never_lower_than_decision_implies():
    low = RiskAssessmentResult(LOW, ())

    parse, target, tool, params, policy = pieces(parameters=["-sV", "-T", "4"])
    resp = decide(parse, target, tool, params, low, policy)
    assert resp.decision == WARNING
    assert resp.risk_level == MEDIUM

    parse, target, tool, params, policy = pieces(parameters=["-sV", "-iR"])
    resp = decide(parse, target, tool, params, low, policy)
    assert resp.decision == DENY
    assert resp.risk_level == HIGH


# ---------- hasil ----------

def test_outcome_carries_command_and_risk():
    outcome = evaluate(BASE)
    assert outcome.command.request.tool == "nmap"
    assert outcome.command.normalized_target == "192.168.100.50"
    assert outcome.risk.level == LOW
    invalid = evaluate({"x": 1})
    assert invalid.command is None


def test_response_is_consistent_model():
    resp = ev()
    assert isinstance(resp, ValidationResponse)
    assert ValidationResponse.model_validate(resp.model_dump()) == resp


def test_reasons_do_not_echo_user_input():
    resp = ev(tool="secretmark", action="secretaction", target="secret.invalid",
              parameters=["-secretmark"])
    text = resp.model_dump_json().lower()
    for marker in ("secretmark", "secretaction", "secret.invalid"):
        assert marker not in text
    resp = ev(parameters=["-sV", "-secretmark"])
    assert "secretmark" not in resp.model_dump_json().lower()


def test_aggregates_reasons_from_all_validators():
    resp = ev(target="192.168.100.51", parameters=["-sV", "-iR"])
    assert resp.decision == DENY
    assert flags(resp) == (True, False, True, False)
    text = joined(resp)
    assert "target:" in text
    assert "-iR" in text
    assert "risk:" in text
