import json

import pytest

from app.core.config import get_settings
from app.core.policy import ScopePolicy
from app.services.command_parser import ParsedCommand, parse_command
from app.services.target_validator import validate_target

BASE = {
    "request_id": "REQ-001",
    "tool": "nmap",
    "action": "service_detection",
    "target": "192.168.100.50",
    "parameters": ["-sV"],
    "requested_by": "laravel-app",
}


def make_policy(targets):
    data = json.loads(get_settings().scope_rules_path.read_text(encoding="utf-8"))
    data["allowed_targets"] = targets
    return ScopePolicy.model_validate(data)


def parsed(target):
    result = parse_command({**BASE, "target": target})
    assert result.valid, result.reasons
    return result.command


IP_POLICY = make_policy([{"type": "ip", "value": "192.168.100.50"}])
CIDR_POLICY = make_policy([{"type": "cidr", "value": "192.168.100.0/24"}])
DOMAIN_SUB_POLICY = make_policy(
    [{"type": "domain", "value": "example.com", "include_subdomains": True}]
)
DOMAIN_EXACT_POLICY = make_policy([{"type": "domain", "value": "example.com"}])


def check(policy, target):
    return validate_target(parsed(target), policy)


# ---------- IP ----------

@pytest.mark.parametrize("target,expected", [
    ("192.168.100.50", True),
    ("192.168.100.50/32", True),
    ("192.168.100.51", False),
    ("192.168.100.5", False),
    ("10.0.0.1", False),
    ("192.168.100.48/30", False),
    ("example.com", False),
])
def test_ip_policy(target, expected):
    assert check(IP_POLICY, target).valid is expected


# ---------- CIDR ----------

@pytest.mark.parametrize("target,expected", [
    ("192.168.100.1", True),
    ("192.168.100.255", True),
    ("192.168.100.0/24", True),
    ("192.168.100.0/25", True),
    ("192.168.101.1", False),
    ("192.168.99.255", False),
    ("192.168.101.0/24", False),
    ("192.168.0.0/16", False),
    ("example.com", False),
])
def test_cidr_policy(target, expected):
    assert check(CIDR_POLICY, target).valid is expected


# ---------- domain ----------

@pytest.mark.parametrize("target,expected", [
    ("example.com", True),
    ("www.example.com", True),
    ("a.b.example.com", True),
    ("Example.COM", True),
    ("evil-example.com", False),
    ("notexample.com", False),
    ("example.com.evil.com", False),
    ("example.org", False),
    ("192.168.100.50", False),
])
def test_domain_with_subdomains(target, expected):
    assert check(DOMAIN_SUB_POLICY, target).valid is expected


@pytest.mark.parametrize("target,expected", [
    ("example.com", True),
    ("www.example.com", False),
    ("evil-example.com", False),
])
def test_domain_exact_only(target, expected):
    assert check(DOMAIN_EXACT_POLICY, target).valid is expected


# ---------- hasil ----------

def test_allowed_result_reports_matched_rule():
    result = check(IP_POLICY, "192.168.100.50")
    assert result.valid
    assert result.matched_rule == "ip:192.168.100.50"
    assert result.reasons == ()


def test_denied_result_has_reason_and_no_rule():
    result = check(IP_POLICY, "10.0.0.1")
    assert not result.valid
    assert result.matched_rule is None
    assert result.reasons


# ---------- fail-closed ----------

@pytest.mark.parametrize("garbage", [None, {}, "192.168.100.50", 123, object()])
def test_non_parsed_command_denied(garbage):
    assert not validate_target(garbage, IP_POLICY).valid


def test_unknown_target_type_denied():
    request = parsed("192.168.100.50").request
    assert not validate_target(ParsedCommand(request, "weird", "x"), IP_POLICY).valid


def test_corrupted_normalized_target_denied():
    request = parsed("192.168.100.50").request
    assert not validate_target(ParsedCommand(request, "ip", "not-an-ip"), IP_POLICY).valid


def test_policy_unavailable_denied(monkeypatch):
    def boom():
        raise RuntimeError("policy rusak")
    monkeypatch.setattr("app.services.target_validator.get_policy", boom)
    assert not validate_target(parsed("192.168.100.50")).valid


def test_reasons_do_not_echo_user_input():
    result = check(IP_POLICY, "evil-secretmark.com")
    assert not result.valid
    assert "secretmark" not in " ".join(result.reasons).lower()


# ---------- kebijakan asli (scope_rules.json) ----------

def test_real_policy_allows_lab_target_only():
    assert validate_target(parsed("192.168.100.50")).valid
    assert not validate_target(parsed("192.168.100.51")).valid
