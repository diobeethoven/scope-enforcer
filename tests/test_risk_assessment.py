import json

import pytest
from pydantic import ValidationError

from app.core.config import get_settings
from app.core.policy import ScopePolicy, get_policy
from app.schemas.command_schema import CommandRequest
from app.schemas.response_schema import RiskLevel
from app.services.command_parser import ParsedCommand, ParseResult, parse_command
from app.services.parameter_validator import validate_parameters
from app.services.risk_assessment import assess_risk
from app.services.target_validator import validate_target
from app.services.tool_validator import ToolValidationResult, validate_tool

LOW, MEDIUM, HIGH = RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH

BASE = {
    "request_id": "REQ-001",
    "tool": "nmap",
    "action": "service_detection",
    "target": "192.168.100.50",
    "parameters": ["-sV"],
    "requested_by": "laravel-app",
}


def pipeline(policy=None, **override):
    parse = parse_command({**BASE, **override})
    if not parse.valid:
        return assess_risk(parse, None, None, None, policy)
    command = parse.command
    target = validate_target(command, policy)
    tool = validate_tool(command, policy)
    params = validate_parameters(command, tool.profile) if tool.valid else None
    return assess_risk(parse, target, tool, params, policy)


def ids(result):
    return {f.rule_id for f in result.factors}


def level_of(result, rule_id):
    return next(f.level for f in result.factors if f.rule_id == rule_id)


def policy_with_base_risk(level):
    data = json.loads(get_settings().scope_rules_path.read_text(encoding="utf-8"))
    data["allowed_tools"]["nmap"]["actions"]["service_detection"]["base_risk"] = level
    return ScopePolicy.model_validate(data)


# ---------- LOW / MEDIUM / HIGH ----------

def test_low_risk_baseline():
    result = pipeline()
    assert result.level == LOW
    assert ids(result) == {"RISK-TARGET", "RISK-TOOL", "RISK-ACTION", "RISK-PARAM"}
    assert all(f.level == LOW for f in result.factors)


@pytest.mark.parametrize("params", [
    ["-sV", "-T", "4"],
    ["-sV", "-p", "1-50"],
])
def test_medium_risk_from_warning_parameters(params):
    result = pipeline(parameters=params)
    assert result.level == MEDIUM
    assert level_of(result, "RISK-PARAM") == MEDIUM


@pytest.mark.parametrize("params", [
    ["-sV", "-iR"],
    ["-sV", "--script", "vuln"],
    ["-sV", "-p", "1-65535"],
    ["-sV", "192.168.100.51"],
    ["-p", "80"],
])
def test_high_risk_from_denied_parameters(params):
    result = pipeline(parameters=params)
    assert result.level == HIGH
    assert level_of(result, "RISK-PARAM") == HIGH


# ---------- target / tool / action ----------

def test_target_out_of_scope_is_high():
    result = pipeline(target="192.168.100.51")
    assert result.level == HIGH
    assert level_of(result, "RISK-TARGET") == HIGH


def test_tool_not_allowed_is_high():
    result = pipeline(tool="hydra", action="connect")
    assert result.level == HIGH
    assert level_of(result, "RISK-TOOL") == HIGH
    assert "RISK-PARAM" not in ids(result)


def test_action_not_allowed_is_high():
    assert pipeline(action="port_scan").level == HIGH


def test_target_type_mismatch_is_high():
    assert pipeline(target="192.168.100.0/24").level == HIGH


def test_whois_with_out_of_scope_domain_is_high():
    result = pipeline(tool="whois", action="domain_lookup", target="example.com", parameters=[])
    assert result.level == HIGH
    assert level_of(result, "RISK-TARGET") == HIGH
    assert level_of(result, "RISK-TOOL") == LOW


# ---------- parse tidak valid ----------

@pytest.mark.parametrize("override", [
    {"parameters": "nmap -sV 192.168.100.50"},
    {"tool": ""},
    {"target": "192.168.100.50;id"},
])
def test_invalid_parse_is_high_single_factor(override):
    result = pipeline(**override)
    assert result.level == HIGH
    assert ids(result) == {"RISK-PARSE"}


# ---------- base_risk dari kebijakan ----------

def test_base_risk_medium_raises_low_command():
    result = pipeline(policy=policy_with_base_risk("MEDIUM"))
    assert result.level == MEDIUM
    assert level_of(result, "RISK-ACTION") == MEDIUM


def test_base_risk_high_dominates():
    assert pipeline(policy=policy_with_base_risk("HIGH")).level == HIGH


def test_base_risk_defaults_to_low_in_real_policy():
    action = get_policy().allowed_tools["nmap"].actions["service_detection"]
    assert action.base_risk == LOW


def test_invalid_base_risk_rejected_by_policy():
    data = json.loads(get_settings().scope_rules_path.read_text(encoding="utf-8"))
    data["allowed_tools"]["nmap"]["actions"]["service_detection"]["base_risk"] = "EXTREME"
    with pytest.raises(ValidationError):
        ScopePolicy.model_validate(data)


# ---------- penggabungan = max ----------

def test_level_is_max_of_factors():
    result = pipeline(parameters=["-sV", "-T", "4"], policy=policy_with_base_risk("MEDIUM"))
    assert result.level == MEDIUM
    result = pipeline(parameters=["-sV", "-iR"], policy=policy_with_base_risk("MEDIUM"))
    assert result.level == HIGH


# ---------- fail-closed ----------

def test_missing_target_result_is_high():
    parse = parse_command(BASE)
    command = parse.command
    tool = validate_tool(command)
    params = validate_parameters(command, tool.profile)
    result = assess_risk(parse, None, tool, params)
    assert result.level == HIGH
    assert "RISK-INCOMPLETE" in ids(result)


def test_missing_param_result_with_valid_tool_is_high():
    parse = parse_command(BASE)
    command = parse.command
    result = assess_risk(parse, validate_target(command), validate_tool(command), None)
    assert result.level == HIGH
    assert "RISK-INCOMPLETE" in ids(result)


def test_unknown_action_in_policy_is_high():
    parse = parse_command(BASE)
    request = CommandRequest.model_construct(
        request_id="REQ-001", tool="nmap", action="ghost",
        target="192.168.100.50", parameters=["-sV"], requested_by="laravel-app",
    )
    command = ParsedCommand(request, "ip", "192.168.100.50")
    profile = get_policy().allowed_tools["nmap"].profiles["service_detection"]
    tool = ToolValidationResult(True, "service_detection", profile, ())
    result = assess_risk(
        ParseResult(True, command, ()), validate_target(command), tool,
        validate_parameters(command, profile),
    )
    assert result.level == HIGH
    assert level_of(result, "RISK-ACTION") == HIGH


@pytest.mark.parametrize("garbage", [None, {}, "x", 123, object()])
def test_garbage_inputs_are_high(garbage):
    assert assess_risk(garbage, garbage, garbage, garbage).level == HIGH
    result = assess_risk(parse_command(BASE), garbage, garbage, garbage)
    assert result.level == HIGH


def test_policy_unavailable_is_high(monkeypatch):
    def boom():
        raise RuntimeError("policy rusak")
    monkeypatch.setattr("app.services.risk_assessment.get_policy", boom)
    assert pipeline().level == HIGH


# ---------- batas tanggung jawab & keamanan teks ----------

def test_result_has_no_decision():
    result = pipeline()
    assert not hasattr(result, "decision")
    assert not hasattr(result, "execution_allowed")


def test_explanations_do_not_echo_user_input():
    result = pipeline(tool="secretmark", action="secretaction", target="secret.invalid")
    text = " ".join(f.explanation for f in result.factors).lower()
    assert "secretmark" not in text
    assert "secretaction" not in text
    assert "secret.invalid" not in text


def test_factors_always_have_rule_id_and_explanation():
    for override in ({}, {"tool": "hydra"}, {"parameters": ["-iR"]}, {"tool": ""}):
        result = pipeline(**override)
        assert result.factors
        assert all(f.rule_id and f.explanation for f in result.factors)
