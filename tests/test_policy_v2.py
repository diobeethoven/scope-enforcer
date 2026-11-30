"""Tes kompiler kebijakan v2 dan perilaku validator pada flag v2."""

import copy
import json

import pytest

from app.core.policy import PolicyError, ScopePolicy, load_policy
from app.core.policy_v2 import compile_v2
from app.schemas.command_schema import CommandRequest
from app.schemas.response_schema import Decision
from app.services.command_parser import ParsedCommand
from app.services.parameter_validator import validate_parameters
from tests.conftest import V2_FILE

ALLOW, WARNING, DENY = Decision.ALLOW, Decision.WARNING, Decision.DENY


def v2():
    return json.loads(V2_FILE.read_text(encoding="utf-8"))


POLICY = ScopePolicy.model_validate(compile_v2(v2()))


def run(tool, action, params, target_type="domain", target="example.com"):
    profile = POLICY.allowed_tools[tool].profiles[action]
    request = CommandRequest.model_construct(
        request_id="REQ-1", tool=tool, action=action, target=target,
        parameters=list(params), requested_by="laravel-app",
    )
    return validate_parameters(ParsedCommand(request, target_type, target), profile)


# ---------- kompilasi ----------

def test_real_v2_file_loads_via_load_policy():
    policy = load_policy(V2_FILE)
    assert policy.policy_version == "2.0.0"
    assert policy.default_policy == "DENY"


def test_all_runtime_tools_compile():
    assert set(POLICY.allowed_tools) >= {"whois", "dig", "nslookup", "host", "nmap", "traceroute"}
    assert "crtsh" not in POLICY.allowed_tools  # parameter URL, bukan flag CLI


def test_production_allowed_targets_not_empty():
    assert v2()["engagement"]["allowed_targets"]


@pytest.mark.parametrize("mutate", [
    lambda d: d["defaults"].update(unknown_flag="warning"),
    lambda d: d["defaults"].update(unknown_tool="allow"),
    lambda d: d["meta"].update(decision_precedence=["allow", "warning", "deny"]),
    lambda d: d["technique_catalog"]["T1046"].update(scope_status="out_of_scope"),
    lambda d: d["tools"]["nmap"]["flags"]["-sV"].update(techniques=["T9999"]),
    lambda d: d["tools"]["nmap"]["flags"]["-sV"].update(arity=7),
    lambda d: d["runtime"].update(default_policy="ALLOW"),
    lambda d: d["runtime"]["risk_policy"].update(HIGH="ALLOW"),
    lambda d: d["defaults"].update(unknown_value="allow"),
    lambda d: d["defaults"].pop("unknown_value"),
    lambda d: d["tools"]["nmap"].update(tested_version=""),
    lambda d: d["tools"]["nmap"].update(tested_version=7.95),
    lambda d: d["runtime"]["actions"].update(ghost={"x": {}}),
])
def test_inconsistent_v2_is_rejected(tmp_path, mutate):
    data = v2()
    mutate(data)
    path = tmp_path / "v2.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_out_of_scope_technique_forces_deny():
    data = v2()
    data["tools"]["whois"]["flags"]["-H"]["techniques"] = ["T1190"]  # initial-access saja
    policy = ScopePolicy.model_validate(compile_v2(data))
    assert policy.allowed_tools["whois"].profiles["domain_lookup"].options["-H"].decision == DENY


def test_mixed_technique_forces_at_least_warning():
    data = v2()
    data["tools"]["whois"]["flags"]["-H"]["techniques"] = ["T1040"]  # taktik campuran
    policy = ScopePolicy.model_validate(compile_v2(data))
    assert policy.allowed_tools["whois"].profiles["domain_lookup"].options["-H"].decision != ALLOW


# ---------- arity tak terverifikasi: tidak pernah ALLOW ----------

def test_unverified_tools_never_allow_any_option_or_subcommand():
    for name, tool in POLICY.allowed_tools.items():
        for profile in tool.profiles.values():
            if profile.arity_verified:
                continue
            for flag, rule in profile.options.items():
                assert rule.decision != ALLOW, (name, flag)
            for sub, rule in profile.subcommands.items():
                assert rule.decision != ALLOW, (name, sub)


def test_unverified_tool_command_is_warning_at_best():
    assert run("mtr", "trace_route", ["-n"]).decision == WARNING


# ---------- flag format v2 ----------

def test_plus_options_are_options_not_positional():
    assert run("dig", "dns_lookup", ["+short"]).decision == ALLOW
    assert run("dig", "dns_lookup", ["+nonexistent"]).decision == DENY


@pytest.mark.parametrize("flag", ["+tries=3", "+tries", "+timeout", "-x", "@8.8.8.8", "axfr"])
def test_attached_and_special_dig_forms_denied(flag):
    assert run("dig", "dns_lookup", [flag]).decision == DENY


def test_dig_value_flag_uses_enum_values():
    assert run("dig", "dns_lookup", ["-t", "MX"]).decision == ALLOW
    assert run("dig", "dns_lookup", ["-t", "AXFR"]).decision == WARNING
    assert run("dig", "dns_lookup", ["-t", "BOGUS"]).decision == DENY


def test_text_value_rejects_paths_and_traversal():
    assert run("dig", "dns_lookup", ["-k", "../etc/passwd"]).decision == DENY
    assert run("dig", "dns_lookup", ["-k", "/etc/passwd"]).decision == DENY


@pytest.mark.parametrize("params", [
    ["-sV", "-iL", "t.txt"],        # target dari file: tidak bisa dicek scope
    ["-sV", "--resume", "log"],
    ["-sV", "-iR", "10"],
])
def test_nmap_scope_bypass_flags_denied(params):
    assert run("nmap", "service_detection", params, "ip", "192.168.100.50").decision == DENY


@pytest.mark.parametrize("tool,action,flag", [
    ("masscan", "port_scan", "--range"),
    ("masscan", "port_scan", "-iL"),
    ("naabu", "port_scan", "-list"),
    ("amass", "subdomain_enumeration", "-cidr"),
    ("dnsrecon", "dns_enumeration", "-r"),
])
def test_scope_bypass_flags_are_deny_in_policy(tool, action, flag):
    profile = POLICY.allowed_tools[tool].profiles[action]
    assert profile.options[flag].decision == DENY


# ---------- flag pembawa target ----------

def test_target_flag_must_be_last():
    assert run("dnsrecon", "dns_enumeration", ["-d"]).decision == WARNING
    assert run("dnsrecon", "dns_enumeration", ["-d", "-v"]).decision == DENY


def test_target_flag_is_required():
    assert run("dnsrecon", "dns_enumeration", ["-v"]).decision == DENY


def test_netdiscover_range_is_the_target():
    r = run("netdiscover", "host_discovery", ["-r"], "cidr", "192.168.100.0/24")
    assert r.decision == WARNING


# ---------- subcommand ----------

def test_subcommand_required_and_known():
    assert run("shodan", "passive_lookup", []).decision == DENY
    assert run("shodan", "passive_lookup", ["bogus"]).decision == DENY


def test_subcommand_categories():
    assert run("shodan", "passive_lookup", ["scan"]).decision == DENY      # deny pada v2
    assert run("shodan", "passive_lookup", ["host"]).decision == WARNING   # unverified -> maks WARNING
    assert run("gobuster", "web_enumeration", ["fuzz"]).decision == DENY


def test_flag_is_not_accepted_in_place_of_subcommand():
    assert run("gobuster", "web_enumeration", ["-q", "dir"]).decision == DENY


def test_unknown_option_in_unverified_tool_denied():
    assert run("mtr", "trace_route", ["--nonexistent"]).decision == DENY


def test_compile_does_not_mutate_input():
    data = v2()
    before = copy.deepcopy(data)
    compile_v2(data)
    assert data == before


# ---------- allowed_targets kosong = kebijakan valid, semua target DENY ----------

def test_empty_allowed_targets_is_valid_and_denies_everything(tmp_path):
    from app.services.decision_engine import evaluate

    data = v2()
    data["engagement"]["allowed_targets"] = []
    path = tmp_path / "v2.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    policy = load_policy(path)
    assert policy.allowed_targets == []
    for tool, action, target in [
        ("nmap", "service_detection", "192.0.2.1"),
        ("whois", "domain_lookup", "example.com"),
        ("dig", "dns_lookup", "example.com"),
    ]:
        cmd = {"request_id": "R1", "tool": tool, "action": action, "target": target,
               "parameters": ["-sV"] if tool == "nmap" else [], "requested_by": "laravel-app"}
        response = evaluate(cmd, policy).response
        assert response.decision == DENY and response.execution_allowed is False
        assert response.validation.target_valid is False


# ---------- nilai bebas (text) mengikuti defaults.unknown_value ----------

def _policy_with_unknown_value(value):
    data = v2()
    data["defaults"]["unknown_value"] = value
    return ScopePolicy.model_validate(compile_v2(data))


def _run_on(policy, tool, action, params, target_type="ip", target="192.0.2.1"):
    profile = policy.allowed_tools[tool].profiles[action]
    request = CommandRequest.model_construct(
        request_id="REQ-1", tool=tool, action=action, target=target,
        parameters=list(params), requested_by="laravel-app",
    )
    return validate_parameters(ParsedCommand(request, target_type, target), profile)


def test_free_text_value_is_never_allow_when_unknown_value_is_warning():
    policy = _policy_with_unknown_value("warning")
    result = _run_on(policy, "nmap", "service_detection", ["-sV", "--host-timeout", "30s"])
    assert result.decision == WARNING


def test_free_text_value_is_deny_when_unknown_value_is_deny():
    policy = _policy_with_unknown_value("deny")
    for flag, value in [("--host-timeout", "30s"), ("--max-retries", "99999"), ("--exclude", "10.0.0.1")]:
        assert _run_on(policy, "nmap", "service_detection", ["-sV", flag, value]).decision == DENY


def test_unknown_value_deny_keeps_flags_with_value_rules_working():
    policy = _policy_with_unknown_value("deny")
    assert _run_on(policy, "nmap", "service_detection", ["-sV", "-T", "3"]).decision == ALLOW
    assert _run_on(policy, "nmap", "service_detection", ["-sV", "-p", "80"]).decision == ALLOW
    assert _run_on(policy, "nmap", "service_detection", ["-sV", "--top-ports", "100"]).decision == ALLOW
    assert _run_on(policy, "dig", "dns_lookup", ["-t", "MX"], "domain", "example.com").decision == ALLOW


def test_tested_version_is_metadata_only():
    base = ScopePolicy.model_validate(compile_v2(v2()))
    data = v2()
    data["tools"]["nmap"]["tested_version"] = "7.95"
    tagged = ScopePolicy.model_validate(compile_v2(data))
    assert tagged.model_dump() == base.model_dump()


# ---------- lint berkas kebijakan nyata ----------

WRITE_FILE_FLAGS = {"-oN", "-oX", "-oG", "-oA", "-oS", "--append-output"}


def test_real_file_lint():
    data = v2()
    assert data["meta"]["policy_version"] != "1.0.1"
    policy = load_policy(V2_FILE)
    assert policy.policy_version == data["meta"]["policy_version"]

    # No file-writing flag may be ALLOW on any active (compiled) tool. The strict
    # "must be DENY" rule is checked on the proposed data (tests/test_policy_proposal.py)
    # until the administrator applies it.
    for name, tool in policy.allowed_tools.items():
        for action, profile in tool.profiles.items():
            for flag in WRITE_FILE_FLAGS & set(profile.options):
                assert profile.options[flag].decision != ALLOW, (name, action, flag)

    # A tool that is not compiled (draft / unregistered) can never produce ALLOW.
    from app.services.decision_engine import evaluate

    for name in set(data["tools"]) - set(policy.allowed_tools):
        cmd = {"request_id": "R1", "tool": name, "action": "anything", "target": "192.0.2.1",
               "parameters": [], "requested_by": "laravel-app"}
        assert evaluate(cmd, policy).response.decision == DENY, name

    # An unverified-arity tool never reaches ALLOW on any option or subcommand.
    for name, tool in policy.allowed_tools.items():
        for profile in tool.profiles.values():
            if not profile.arity_verified:
                assert all(r.decision != ALLOW for r in profile.options.values()), name
