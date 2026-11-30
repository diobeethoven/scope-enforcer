"""
Phase 2 engine constructs, tested on a tiny hand-made v2 fixture (not the real files).

Covers: local-target sentinel, positional rules, required any-of, companion rules,
number_min (decimal lower bound), pattern values, bundled flags, generic object/verb
tables, always_deny, loader invariants. Policy 2.0.2 must compile to exactly the same
internal policy as before (hash pinned below, computed with the pre-Phase-2 code).
"""

import copy
import hashlib
import json
from pathlib import Path

import pytest

from app.core.policy import PolicyError, ScopePolicy, TargetRule, load_policy
from app.core.policy_v2 import compile_v2
from app.schemas.response_schema import Decision
from app.services.decision_engine import evaluate

ROOT = Path(__file__).resolve().parent.parent
POLICY_2_0_2 = ROOT / "policy_v2" / "scope_rules.v2.0.2.candidate.json"
# sha256 of the compiled 2.0.2 policy (model_dump, exclude_defaults, sorted keys),
# computed with the code from BEFORE Phase 2.
COMPILED_2_0_2_SHA256 = "e51b762eb066bd7c22ffe1f789c5c6c821474067b77a67c9e7e9f9603138a426"

IFACE = r"[A-Za-z][A-Za-z0-9._-]{0,14}"


def flag(category="allow", arity=0, **extra):
    return {"techniques": ["T1016"], "category": category, "reason": f"alasan {category}",
            "source": "test", "arity": arity, **extra}


def verb(category, reason="alasan"):
    return {"category": category, "reason": reason}


def fixture():
    return {
        "meta": {"policy_version": "9.9.9", "attack_version": "20.1", "attack_spec_version": "3.3.0",
                 "scope": ["x"], "decision_precedence": ["deny", "warning", "allow"]},
        "engagement": {"scope_name": "fixture", "allowed_targets": [{"type": "ip", "value": "192.0.2.1"}]},
        "defaults": {"unknown_tool": "deny", "unknown_flag": "deny", "unknown_value": "deny",
                     "max_targets_per_command": 1, "unknown_subcommand": "deny"},
        "attack_scope_policy": {"source": "t", "allowed_tactics": ["reconnaissance", "discovery"],
                                "technique_all_tactics_allowed": "allow_by_flag_rules",
                                "technique_some_tactics_outside": "warning",
                                "technique_all_tactics_outside": "deny"},
        "technique_catalog": {
            "T1016": {"name": "n", "scope_status": "in_scope", "tactics": ["discovery"]},
            "T1040": {"name": "Network Sniffing", "scope_status": "mixed",
                      "tactics": ["credential-access", "discovery"]},
        },
        "tools": {
            "pingx": {"kind": "active", "arity_verified": True,
                      "default": {"techniques": ["T1016"], "category": "allow", "reason": "r", "source": "t"},
                      "flags": {
                          "-n": flag(), "-f": flag("deny"), "-A": flag("warning"),
                          "-c": flag(arity=1, numeric={"allow_max": 10, "warning_max": 100}),
                          "-w": flag(arity=1, numeric={"allow_max": 30, "warning_max": 120}),
                          "-i": flag(arity=1, numeric={"direction": "min", "allow_min": 1, "warning_min": 0.2}),
                          "-I": flag(arity=1, pattern=rf"^{IFACE}$"),
                      }},
            "ipx": {"kind": "local", "arity_verified": True,
                    "default": {"techniques": ["T1016"], "category": "deny", "reason": "r", "source": "t"},
                    "flags": {"-br": flag(), "-f": flag(arity=1, values={"inet": "allow", "inet6": "allow"}),
                              "-b": flag("deny", arity=1)},
                    "objects": {
                        "address": {"aliases": ["a", "addr", "address"], "techniques": ["T1016"],
                                    "verbs": {"show": verb("allow"), "list": verb("allow"),
                                              "add": verb("deny", "mengubah konfigurasi"),
                                              "flush": verb("deny")}},
                        "netns": {"aliases": ["netns"], "techniques": ["T1016"],
                                  "verbs": {"list": verb("allow"), "exec": verb("deny", "menjalankan perintah")}},
                        "monitor": {"aliases": ["monitor"], "techniques": ["T1016"],
                                    "verbs": {"*": verb("warning", "berjalan terus")}},
                    },
                    "object_args": {"dev": {"arity": 1, "pattern": rf"^{IFACE}$"}, "up": {"arity": 0}},
                    "object_args_allowed": ["dev", "up"]},
            "ssx": {"kind": "local", "arity_verified": True,
                    "default": {"techniques": ["T1016"], "category": "allow", "reason": "r", "source": "t"},
                    "flags": {"-t": flag(), "-u": flag(), "-l": flag(), "-n": flag(),
                              "-p": flag("warning"), "-K": flag("deny"),
                              "-f": flag(arity=1, values={"inet": "allow"})}},
            "datex": {"kind": "local", "arity_verified": True,
                      "default": {"techniques": ["T1016"], "category": "allow", "reason": "r", "source": "t"},
                      "flags": {"-u": flag(), "-s": flag("deny", arity=1)}},
            "ifx": {"kind": "local", "arity_verified": True,
                    "default": {"techniques": ["T1016"], "category": "allow", "reason": "r", "source": "t"},
                    "flags": {"-a": flag(), "-s": flag()}},
            "freex": {"kind": "local", "arity_verified": True,
                      "default": {"techniques": ["T1016"], "category": "allow", "reason": "r", "source": "t"},
                      "flags": {"-h": flag(), "-s": flag(arity=1, numeric={"allow_max": 60, "warning_max": 3600}),
                                "-c": flag(arity=1, numeric={"allow_max": 10, "warning_max": 100})}},
            "hostx": {"kind": "local", "arity_verified": True,
                      "default": {"techniques": ["T1016"], "category": "allow", "reason": "r", "source": "t"},
                      "flags": {"-s": flag(), "-F": flag("deny", arity=1)}},
            "snifx": {"kind": "sniffing", "arity_verified": True, "always_deny": True,
                      "default": {"techniques": ["T1040"], "category": "deny",
                                  "reason": "menyadap lalu lintas (T1040 Network Sniffing).", "source": "t"},
                      "flags": {}},
            "netx": {"kind": "active", "arity_verified": True,
                     "default": {"techniques": ["T1016"], "category": "allow", "reason": "r", "source": "t"},
                     "flags": {"-n": flag()}},
        },
        "runtime": {
            "default_policy": "DENY",
            "global_rules": {"max_parameters": 20, "forbidden_characters": [";", "|", "&", "$", " "]},
            "risk_policy": {"LOW": "ALLOW", "MEDIUM": "WARNING", "HIGH": "DENY"},
            "unverified_arity_max_decision": "deny",
            "force_deny": {},
            "actions": {
                "pingx": {"connectivity_check": {
                    "target_types": ["ip", "domain"], "base_risk": "LOW", "max_duration_seconds": 60,
                    "required_any_of": [["-c", "-w"]]}},
                "ipx": {"local_info": {"target_types": ["local"], "base_risk": "LOW", "max_duration_seconds": 10}},
                "ssx": {"local_info": {
                    "target_types": ["local"], "base_risk": "LOW", "max_duration_seconds": 10,
                    "bundled_flags": True, "max_positional": 3,
                    "positional": {"pattern": r"^[A-Za-z0-9._:/-]{1,64}$", "category": "warning",
                                   "reason": "ekspresi filter"}}},
                "datex": {"local_info": {
                    "target_types": ["local"], "base_risk": "LOW", "max_duration_seconds": 10,
                    "max_positional": 1,
                    "positional": {"pattern": r"^\+[A-Za-z0-9%_:./,-]{0,60}$"}}},
                "ifx": {"local_info": {
                    "target_types": ["local"], "base_risk": "LOW", "max_duration_seconds": 10,
                    "max_positional": 1,
                    "positional": {"pattern": rf"^{IFACE}$",
                                   "deny_values": ["up", "down", "mtu", "netmask", "broadcast", "promisc",
                                                   "-promisc", "allmulti", "hw", "txqueuelen", "metric",
                                                   "pointopoint", "arp", "add", "del", "tunnel"]}}},
                "freex": {"local_info": {
                    "target_types": ["local"], "base_risk": "LOW", "max_duration_seconds": 10,
                    "companion_rules": [{"option": "-s", "any_of": ["-c"], "category": "warning",
                                         "reason": "berjalan terus tanpa -c"}]}},
                "hostx": {"local_info": {"target_types": ["local"], "base_risk": "LOW", "max_duration_seconds": 10}},
                "snifx": {"packet_capture": {"target_types": ["local"], "base_risk": "LOW",
                                             "max_duration_seconds": 10}},
                "netx": {"connectivity_check": {"target_types": ["ip"], "base_risk": "LOW",
                                                "max_duration_seconds": 10}},
            },
            "actions_pending": {},
        },
    }


@pytest.fixture(scope="module")
def policy():
    return ScopePolicy.model_validate(compile_v2(fixture()))


IP = "192.0.2.1"


def ask(policy, tool, action, target, params):
    outcome = evaluate({"request_id": "T1", "tool": tool, "action": action, "target": target,
                        "parameters": params, "requested_by": "laravel-app"}, policy)
    return outcome.response


def decision(policy, tool, action, target, params):
    return ask(policy, tool, action, target, params).decision


def codes(resp):
    return [d.code for d in resp.reason_details]


PING = ("pingx", "connectivity_check", IP)
LOCAL = "local"


# ---------- policy 2.0.2 unchanged ----------

def test_policy_2_0_2_compiles_to_the_same_internal_policy():
    policy = load_policy(POLICY_2_0_2)
    dump = json.dumps(policy.model_dump(mode="json", exclude_defaults=True), sort_keys=True)
    assert hashlib.sha256(dump.encode()).hexdigest() == COMPILED_2_0_2_SHA256
    assert policy.policy_version == "2.0.2"


def test_policy_2_0_2_has_no_phase2_constructs():
    policy = load_policy(POLICY_2_0_2)
    for name, tool in policy.allowed_tools.items():
        assert not tool.always_deny, name
        for profile in tool.profiles.values():
            assert profile.max_positional == 0 and profile.positional is None
            assert not (profile.required_any_of or profile.companion_rules or profile.bundled_flags
                        or profile.objects), name
        for action in tool.actions.values():
            assert "local" not in action.target_types, name


# ---------- local target sentinel ----------

def test_local_target_valid_only_for_local_actions(policy):
    assert decision(policy, "hostx", "local_info", LOCAL, []) == Decision.ALLOW
    resp = ask(policy, "hostx", "local_info", LOCAL, [])
    assert resp.validation.target_valid and [c.code for c in resp.checks][:3] == [
        "REQUEST_VALID", "TARGET_IN_SCOPE", "TOOL_ALLOWED"]


def test_local_sent_to_network_action_is_denied(policy):
    for tool, action in (("pingx", "connectivity_check"), ("netx", "connectivity_check")):
        resp = ask(policy, tool, action, LOCAL, ["-c", "1"])
        assert resp.decision == Decision.DENY and "TARGET_TYPE_NOT_ALLOWED" in codes(resp)


def test_network_target_sent_to_local_action_is_denied(policy):
    for target in (IP, "example.com", "192.0.2.0/24", "10.1.1.1"):
        resp = ask(policy, "hostx", "local_info", target, [])
        assert resp.decision == Decision.DENY, target
        assert resp.execution_allowed is False


@pytest.mark.parametrize("target", ["LOCAL", "Local", "localhost", "local.", "loca1"])
def test_only_exact_lowercase_sentinel_is_local(policy, target):
    assert decision(policy, "hostx", "local_info", target, []) == Decision.DENY


def test_local_is_not_a_registrable_target():
    with pytest.raises(ValueError):
        TargetRule(type="local", value="local")
    data = fixture()
    data["engagement"]["allowed_targets"].append({"type": "domain", "value": "local"})
    with pytest.raises(ValueError):
        ScopePolicy.model_validate(compile_v2(data))


def test_local_cannot_be_mixed_with_network_types_in_one_action():
    data = fixture()
    data["runtime"]["actions"]["hostx"]["local_info"]["target_types"] = ["local", "ip"]
    with pytest.raises(ValueError):
        ScopePolicy.model_validate(compile_v2(data))


# ---------- positional arguments per action ----------

def test_positional_default_is_zero(policy):
    assert decision(policy, "hostx", "local_info", LOCAL, ["newname"]) == Decision.DENY
    assert "PARAM_POSITIONAL_NOT_ALLOWED" in codes(ask(policy, "hostx", "local_info", LOCAL, ["newname"]))


def test_positional_over_limit_denied(policy):
    assert decision(policy, "ifx", "local_info", LOCAL, ["eth0"]) == Decision.ALLOW
    resp = ask(policy, "ifx", "local_info", LOCAL, ["eth0", "eth1"])
    assert resp.decision == Decision.DENY and "PARAM_POSITIONAL_NOT_ALLOWED" in codes(resp)


@pytest.mark.parametrize("value", ["10.0.0.1", "0eth", "eth0:1/x", "a" * 16])
def test_positional_wrong_pattern_denied(policy, value):
    resp = ask(policy, "ifx", "local_info", LOCAL, [value])
    assert resp.decision == Decision.DENY and "PARAM_POSITIONAL_INVALID" in codes(resp)


@pytest.mark.parametrize("word", ["up", "down", "mtu", "netmask", "broadcast", "promisc", "allmulti",
                                  "hw", "txqueuelen", "metric", "pointopoint", "arp", "add", "del", "tunnel"])
def test_positional_modifier_keywords_denied(policy, word):
    resp = ask(policy, "ifx", "local_info", LOCAL, [word])
    assert resp.decision == Decision.DENY and "PARAM_POSITIONAL_INVALID" in codes(resp)


def test_modifier_keyword_after_interface_denied(policy):
    assert decision(policy, "ifx", "local_info", LOCAL, ["eth0", "up"]) == Decision.DENY
    assert decision(policy, "ifx", "local_info", LOCAL, ["eth0", "netmask", "255.0.0.0"]) == Decision.DENY


def test_positional_rule_decision_warning(policy):
    resp = ask(policy, "ssx", "local_info", LOCAL, ["established"])
    assert resp.decision == Decision.WARNING and "PARAM_POSITIONAL_NEEDS_REVIEW" in codes(resp)
    assert resp.authorization is None if hasattr(resp, "authorization") else True
    assert decision(policy, "ssx", "local_info", LOCAL, ["state", "established", "x"]) == Decision.WARNING
    assert decision(policy, "ssx", "local_info", LOCAL, ["a", "b", "c", "d"]) == Decision.DENY


def test_plus_positional_only_where_allowed(policy):
    assert decision(policy, "datex", "local_info", LOCAL, ["+%F"]) == Decision.ALLOW
    assert decision(policy, "datex", "local_info", LOCAL, ["foo"]) == Decision.DENY
    assert decision(policy, "datex", "local_info", LOCAL, ["+%F", "+%T"]) == Decision.DENY
    assert decision(policy, "datex", "local_info", LOCAL, ["-s", "x"]) == Decision.DENY
    # without a positional rule a "+..." token is an unknown option (unchanged behaviour)
    assert "PARAM_OPTION_UNKNOWN" in codes(ask(policy, "hostx", "local_info", LOCAL, ["+short"]))


def test_positional_rule_requires_max_positional():
    data = fixture()
    del data["runtime"]["actions"]["ifx"]["local_info"]["positional"]
    with pytest.raises(ValueError):
        ScopePolicy.model_validate(compile_v2(data))


# ---------- required any-of ----------

def test_required_any_of(policy):
    resp = ask(policy, *PING, ["-n"])
    assert resp.decision == Decision.DENY and "PARAM_REQUIRED_ANY_MISSING" in codes(resp)
    assert decision(policy, *PING, []) == Decision.DENY
    assert decision(policy, *PING, ["-c", "4"]) == Decision.ALLOW
    assert decision(policy, *PING, ["-w", "10"]) == Decision.ALLOW
    assert decision(policy, *PING, ["-c", "4", "-w", "10"]) == Decision.ALLOW


# ---------- companion rules ----------

def test_companion_rule(policy):
    assert decision(policy, "freex", "local_info", LOCAL, ["-h"]) == Decision.ALLOW
    resp = ask(policy, "freex", "local_info", LOCAL, ["-s", "5"])
    assert resp.decision == Decision.WARNING and "PARAM_COMPANION_NEEDS_REVIEW" in codes(resp)
    assert decision(policy, "freex", "local_info", LOCAL, ["-s", "5", "-c", "3"]) == Decision.ALLOW
    assert decision(policy, "freex", "local_info", LOCAL, ["-s", "5", "-c", "101"]) == Decision.DENY


# ---------- numeric: direction min, decimals ----------

@pytest.mark.parametrize("value,expected", [
    ("1", Decision.ALLOW), ("1.0", Decision.ALLOW), ("2.5", Decision.ALLOW), ("100", Decision.ALLOW),
    ("0.99", Decision.WARNING), ("0.5", Decision.WARNING), ("0.2", Decision.WARNING),
    ("0.19", Decision.DENY), ("0.1", Decision.DENY), ("0", Decision.DENY),
    ("-1", Decision.DENY), ("abc", Decision.DENY), ("1e3", Decision.DENY), ("1.2.3", Decision.DENY),
    ("0,5", Decision.DENY),
])
def test_number_min_boundaries(policy, value, expected):
    assert decision(policy, *PING, ["-c", "4", "-i", value]) == expected


def test_number_min_exact_boundary_codes(policy):
    assert "PARAM_VALUE_NEEDS_REVIEW" in codes(ask(policy, *PING, ["-c", "4", "-i", "0.5"]))
    assert "PARAM_VALUE_OVER_LIMIT" in codes(ask(policy, *PING, ["-c", "4", "-i", "0.1"]))
    assert "PARAM_VALUE_INVALID" in codes(ask(policy, *PING, ["-c", "4", "-i", "abc"]))


@pytest.mark.parametrize("value,expected", [
    ("10", Decision.ALLOW), ("11", Decision.WARNING), ("100", Decision.WARNING), ("101", Decision.DENY),
])
def test_numeric_max_unchanged(policy, value, expected):
    assert decision(policy, *PING, ["-c", value]) == expected


# ---------- flag value restricted by a pattern ----------

@pytest.mark.parametrize("value,expected", [
    ("eth0", Decision.ALLOW), ("lo", Decision.ALLOW), ("br-lab.1", Decision.ALLOW),
    ("8.8.8.8", Decision.DENY), ("0eth", Decision.DENY), ("eth0/1", Decision.DENY),
    ("a" * 16, Decision.DENY), ("fe80::1", Decision.DENY),
])
def test_pattern_value(policy, value, expected):
    assert decision(policy, *PING, ["-c", "4", "-I", value]) == expected


# ---------- bundled flags ----------

def test_bundled_flags(policy):
    assert decision(policy, "ssx", "local_info", LOCAL, ["-tuln"]) == Decision.ALLOW
    assert decision(policy, "ssx", "local_info", LOCAL, ["-t", "-u", "-l", "-n"]) == Decision.ALLOW
    resp = ask(policy, "ssx", "local_info", LOCAL, ["-tulpn"])
    assert resp.decision == Decision.WARNING and "PARAM_OPTION_NEEDS_REVIEW" in codes(resp)


def test_bundle_with_one_unknown_or_forbidden_flag_is_denied_whole(policy):
    assert decision(policy, "ssx", "local_info", LOCAL, ["-tuz"]) == Decision.DENY
    assert decision(policy, "ssx", "local_info", LOCAL, ["-tuK"]) == Decision.DENY
    assert decision(policy, "ssx", "local_info", LOCAL, ["-tf"]) == Decision.DENY   # arity-1 flag in a bundle
    assert decision(policy, "ssx", "local_info", LOCAL, ["-tt"]) == Decision.DENY   # duplicate


def test_bundles_are_off_by_default(policy):
    assert decision(policy, "freex", "local_info", LOCAL, ["-hh"]) == Decision.DENY
    assert "PARAM_OPTION_UNKNOWN" in codes(ask(policy, "freex", "local_info", LOCAL, ["-hh"]))


# ---------- generic object / verb ----------

@pytest.mark.parametrize("params,expected", [
    (["addr"], Decision.ALLOW),                         # no verb == show
    (["a"], Decision.ALLOW),                            # alias
    (["address", "show"], Decision.ALLOW),
    (["addr", "ls"], Decision.DENY),                    # verb not in the table
    (["-br", "addr"], Decision.ALLOW),                  # leading option
    (["addr", "show", "dev", "eth0"], Decision.ALLOW),
    (["addr", "show", "up"], Decision.ALLOW),
    (["addr", "show", "dev", "eth0", "up"], Decision.ALLOW),
    (["addr", "show", "dev", "10.0.0.1"], Decision.DENY),
    (["addr", "show", "dev"], Decision.DENY),
    (["addr", "show", "scope", "global"], Decision.DENY),   # object arg outside the list
    (["addr", "show", "-s"], Decision.DENY),
    (["addr", "add", "10.0.0.5/24", "dev", "eth0"], Decision.DENY),
    (["addr", "flush", "dev", "eth0"], Decision.DENY),
    (["tunnel"], Decision.DENY),                        # unknown object
    ([], Decision.DENY),                                # no object at all
    (["netns", "exec", "x", "ls"], Decision.DENY),
    (["netns"], Decision.ALLOW),                        # default verb falls back to list
    (["netns", "list"], Decision.ALLOW),
    (["monitor"], Decision.WARNING),
    (["monitor", "address"], Decision.WARNING),
    (["-b", "file"], Decision.DENY),
    (["-f", "inet", "addr"], Decision.ALLOW),
    (["-f", "foo", "addr"], Decision.DENY),
])
def test_object_verb(policy, params, expected):
    assert decision(policy, "ipx", "local_info", LOCAL, params) == expected, params


def test_object_codes(policy):
    assert "PARAM_OBJECT_UNKNOWN" in codes(ask(policy, "ipx", "local_info", LOCAL, ["tunnel"]))
    assert "PARAM_VERB_FORBIDDEN" in codes(ask(policy, "ipx", "local_info", LOCAL, ["addr", "add"]))
    assert "PARAM_VERB_UNKNOWN" in codes(ask(policy, "ipx", "local_info", LOCAL, ["addr", "ls"]))
    assert "PARAM_OBJECT_ARG_INVALID" in codes(ask(policy, "ipx", "local_info", LOCAL, ["addr", "show", "x", "y"]))
    assert "PARAM_VERB_NEEDS_REVIEW" in codes(ask(policy, "ipx", "local_info", LOCAL, ["monitor"]))


def test_object_table_invariants():
    data = fixture()
    data["tools"]["ipx"]["objects"] = {}
    with pytest.raises(ValueError):
        compile_v2(data)
    data = fixture()
    data["tools"]["ipx"]["objects"]["address"]["verbs"] = {}
    with pytest.raises(ValueError):
        compile_v2(data)
    data = fixture()
    data["tools"]["ipx"]["object_args_allowed"] = ["dev", "up", "netns"]
    with pytest.raises(ValueError):
        compile_v2(data)


def test_subcommands_without_table_rejected_but_unused_tools_unaffected():
    data = fixture()
    data["tools"]["hostx"]["subcommands"] = {}
    with pytest.raises(ValueError):
        compile_v2(data)
    data = fixture()
    data["tools"]["unused"] = {"kind": "active", "arity_verified": True, "subcommands": {},
                               "default": {"techniques": ["T1016"], "category": "allow", "reason": "r",
                                           "source": "t"}, "flags": {}}
    ScopePolicy.model_validate(compile_v2(data))  # not in runtime.actions -> not compiled


# ---------- always_deny ----------

@pytest.mark.parametrize("target,params", [
    (LOCAL, []), (LOCAL, ["-i", "eth0"]), (LOCAL, ["-w", "x.pcap"]), (IP, []), ("example.com", ["-n"]),
])
def test_always_deny(policy, target, params):
    resp = ask(policy, "snifx", "packet_capture", target, params)
    assert resp.decision == Decision.DENY and resp.execution_allowed is False
    assert "TOOL_ALWAYS_DENIED" in codes(resp)
    assert any("T1040" in reason for reason in resp.reasons)
    assert "TOOL_ALLOWED" not in [c.code for c in resp.checks]


def test_always_deny_any_action_name(policy):
    resp = ask(policy, "snifx", "whatever", LOCAL, [])
    assert resp.decision == Decision.DENY and "TOOL_ALWAYS_DENIED" in codes(resp)


# ---------- the rest of the engine still behaves ----------

def test_allow_has_checks_and_no_violations(policy):
    resp = ask(policy, *PING, ["-c", "4"])
    assert resp.decision == Decision.ALLOW and resp.reason_details == []
    assert [c.code for c in resp.checks][-2:] == ["PARAMETERS_ALLOWED", "RISK_LOW"]


def test_forbidden_flag_and_unknown_flag_still_deny(policy):
    assert decision(policy, *PING, ["-c", "4", "-f"]) == Decision.DENY
    assert decision(policy, *PING, ["-c", "4", "--bogus"]) == Decision.DENY
    assert decision(policy, *PING, ["-c", "4", "-A"]) == Decision.WARNING


def test_unregistered_tool_denied(policy):
    for tool in ("rm", "bash", "sudo", "curl", "wget", "cat"):
        resp = ask(policy, tool, "local_info", LOCAL, [])
        assert resp.decision == Decision.DENY and "TOOL_NOT_ALLOWED" in codes(resp)


def test_compile_does_not_mutate_input():
    data = fixture()
    before = copy.deepcopy(data)
    compile_v2(data)
    assert data == before


def test_invalid_phase2_data_makes_loader_fail(tmp_path):
    data = fixture()
    data["tools"]["pingx"]["flags"]["-I"]["pattern"] = "("          # invalid regex
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)
    data = fixture()
    data["tools"]["pingx"]["flags"]["-i"]["numeric"]["warning_min"] = 5   # warning_min > allow_min
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)
