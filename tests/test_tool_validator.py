import json

import pytest

from app.core.config import get_settings
from app.core.policy import ScopePolicy
from app.schemas.command_schema import CommandRequest
from app.services.command_parser import ParsedCommand, parse_command
from app.services.tool_validator import (
    ACTION_NOT_ALLOWED,
    TARGET_TYPE_NOT_ALLOWED,
    TOOL_NOT_ALLOWED,
    validate_tool,
)

BASE = {
    "request_id": "REQ-001",
    "tool": "nmap",
    "action": "service_detection",
    "target": "192.168.100.50",
    "parameters": [],
    "requested_by": "laravel-app",
}


def parsed(**override):
    result = parse_command({**BASE, **override})
    assert result.valid, result.reasons
    return result.command


def load_policy_data():
    return json.loads(get_settings().scope_rules_path.read_text(encoding="utf-8"))


# ---------- kombinasi valid ----------

def test_nmap_service_detection_valid():
    result = validate_tool(parsed())
    assert result.valid
    assert result.profile_name == "service_detection"
    assert result.profile is not None
    assert result.reasons == ()


def test_whois_domain_lookup_valid():
    result = validate_tool(parsed(tool="whois", action="domain_lookup", target="example.com"))
    assert result.valid
    assert result.profile_name == "domain_lookup"


# ---------- tool tidak diizinkan ----------

@pytest.mark.parametrize("tool", ["hydra", "sqlmap", "whatweb", "curl"])
def test_tool_not_in_policy_denied(tool):
    # dig/nslookup/whatweb ada di daftar master prompt, tetapi belum punya
    # profile argumen di kebijakan -> harus ditolak.
    result = validate_tool(parsed(tool=tool))
    assert not result.valid
    assert result.profile is None
    assert result.reasons == (TOOL_NOT_ALLOWED,)


# ---------- action tidak diizinkan ----------

@pytest.mark.parametrize("tool,action", [
    ("nmap", "port_scan"),
    ("nmap", "domain_lookup"),      # action milik tool lain
    ("whois", "service_detection"),  # action milik tool lain
])
def test_action_not_allowed_denied(tool, action):
    result = validate_tool(parsed(tool=tool, action=action))
    assert not result.valid
    assert result.reasons == (ACTION_NOT_ALLOWED,)


# ---------- tipe target tidak cocok ----------

@pytest.mark.parametrize("tool,action,target", [
    ("nmap", "service_detection", "192.168.100.0/24"),
    ("nmap", "service_detection", "example.com"),
    ("whois", "domain_lookup", "192.168.100.50"),
    ("whois", "domain_lookup", "192.168.100.0/24"),
])
def test_target_type_mismatch_denied(tool, action, target):
    result = validate_tool(parsed(tool=tool, action=action, target=target))
    assert not result.valid
    assert result.reasons == (TARGET_TYPE_NOT_ALLOWED,)


def test_policy_controls_target_types():
    data = load_policy_data()
    data["allowed_tools"]["nmap"]["actions"]["service_detection"]["target_types"] = ["ip", "cidr"]
    relaxed = ScopePolicy.model_validate(data)
    cidr_command = parsed(target="192.168.100.0/24")
    assert validate_tool(cidr_command, relaxed).valid          # kebijakan longgar
    assert not validate_tool(cidr_command).valid                # kebijakan asli


# ---------- data rusak / nama tidak persis ----------

@pytest.mark.parametrize("tool", ["", "NMAP", "Nmap", " nmap"])
def test_non_exact_tool_name_denied(tool):
    request = CommandRequest.model_construct(
        request_id="REQ-001", tool=tool, action="service_detection",
        target="192.168.100.50", parameters=[], requested_by="laravel-app",
    )
    command = ParsedCommand(request, "ip", "192.168.100.50")
    assert not validate_tool(command).valid


# ---------- fail-closed ----------

@pytest.mark.parametrize("garbage", [None, {}, "nmap", 123, object()])
def test_non_parsed_command_denied(garbage):
    assert not validate_tool(garbage).valid


def test_policy_unavailable_denied(monkeypatch):
    def boom():
        raise RuntimeError("policy rusak")
    monkeypatch.setattr("app.services.tool_validator.get_policy", boom)
    assert not validate_tool(parsed()).valid


def test_reasons_do_not_echo_user_input():
    result = validate_tool(parsed(tool="secretmark"))
    assert not result.valid
    assert "secretmark" not in " ".join(result.reasons).lower()


def test_denied_result_has_no_profile():
    result = validate_tool(parsed(tool="hydra"))
    assert result.profile_name is None
    assert result.profile is None


# ---------- kebijakan asli ----------

def test_real_policy_profile_details():
    result = validate_tool(parsed())
    assert result.valid
    assert result.profile.max_duration_seconds == 300
    assert "-sV" in result.profile.required_options
