"""
Candidate policy 2.1.0 (policy_v2/scope_rules.v2.1.0.candidate.json), tested with the real file.

The six active tools must not change; the new basic Linux commands follow the approved
decisions. The candidate is NOT deployed: these tests never touch the active policy file.
"""

import json
import re
from pathlib import Path

import pytest

from app.core.policy import load_policy
from app.core.policy_check import check
from app.schemas.response_schema import Decision
from app.services.decision_engine import evaluate

ROOT = Path(__file__).resolve().parent.parent
CANDIDATE = ROOT / "policy_v2" / "scope_rules.v2.1.0.candidate.json"
ACTIVE_202 = ROOT / "policy_v2" / "scope_rules.v2.0.2.candidate.json"
EVIDENCE = ROOT / "policy_v2" / "arity_batch_a.txt"
OLD_TOOLS = ("whois", "dig", "nslookup", "host", "nmap", "traceroute")
TIER_A = ("pwd", "whoami", "id", "date", "uptime", "uname", "df", "free")
LAB, DOC = "10.99.99.1", "192.0.2.1"


@pytest.fixture(scope="module")
def policy():
    return load_policy(CANDIDATE)


@pytest.fixture(scope="module")
def old_policy():
    return load_policy(ACTIVE_202)


def ask(policy, tool, action, target, params):
    return evaluate({"request_id": "C1", "tool": tool, "action": action, "target": target,
                     "parameters": params, "requested_by": "laravel-app"}, policy).response


def dec(policy, tool, action, target, params):
    return ask(policy, tool, action, target, params).decision


def local(policy, tool, params):
    return dec(policy, tool, "local_info", "local", params)


def codes(resp):
    return [d.code for d in resp.reason_details]


A, W, D = Decision.ALLOW, Decision.WARNING, Decision.DENY


# ---------- file level ----------

def test_candidate_passes_policy_check():
    ok, lines = check(CANDIDATE)
    assert ok and lines == ["OK policy_version=2.1.0 tools=23 allowed_targets=2"]


def test_version_defaults_and_targets_identical_to_active():
    new, old = json.loads(CANDIDATE.read_text()), json.loads(ACTIVE_202.read_text())
    assert new["meta"]["policy_version"] == "2.1.0" and old["meta"]["policy_version"] == "2.0.2"
    assert new["engagement"] == old["engagement"]
    assert [t["value"] for t in new["engagement"]["allowed_targets"]] == [DOC, LAB]
    assert new["defaults"] == old["defaults"]
    assert new["defaults"]["unknown_flag"] == "deny" and new["defaults"]["unknown_value"] == "deny"
    assert new["runtime"]["force_deny"] == old["runtime"]["force_deny"]
    assert new["runtime"]["risk_policy"] == old["runtime"]["risk_policy"]


def test_local_is_not_an_allowed_target_and_examples_are_not_used():
    text = CANDIDATE.read_text()
    new = json.loads(text)
    assert all(t["value"] != "local" for t in new["engagement"]["allowed_targets"])
    assert "192.168.1.10" not in text and "engagement_example" not in text


def test_six_active_tools_data_is_unchanged():
    new, old = json.loads(CANDIDATE.read_text()), json.loads(ACTIVE_202.read_text())
    for tool in OLD_TOOLS:
        assert new["tools"][tool] == old["tools"][tool], tool
        assert new["runtime"]["actions"][tool] == old["runtime"]["actions"][tool], tool
    for tid, entry in old["technique_catalog"].items():
        assert new["technique_catalog"][tid] == entry


def test_six_active_tools_compile_identically(policy, old_policy):
    def comparable(rule):
        dump = rule.model_dump()
        for profile in dump["profiles"].values():
            profile.pop("description")  # only text, contains the policy version number
        return dump

    for tool in OLD_TOOLS:
        assert comparable(policy.allowed_tools[tool]) == comparable(old_policy.allowed_tools[tool]), tool


OLD_VECTORS = [
    ("nmap", "service_detection", DOC, ["-sV", "-p", "80,443"], A),
    ("nmap", "service_detection", LAB, ["-sV", "-p", "1-1001"], W),
    ("nmap", "service_detection", LAB, ["-sV", "-p", "1-5001"], D),
    ("nmap", "service_detection", LAB, ["-sV", "-T", "4"], W),
    ("nmap", "service_detection", LAB, ["-sV", "-p-"], D),
    ("nmap", "port_scan", LAB, ["-sT", "-p", "80"], A),
    ("nmap", "service_detection", "10.1.1.1", ["-sV"], D),
    ("whois", "domain_lookup", "example.com", [], D),
    ("dig", "dns_lookup", "example.com", [], D),
    ("traceroute", "trace_route", LAB, [], A),
    ("traceroute", "trace_route", LAB, ["-s", "1.1.1.1"], D),
    ("host", "dns_lookup", LAB, [], D),
]


@pytest.mark.parametrize("tool,action,target,params,expected", OLD_VECTORS)
def test_old_vectors_same_decision_on_both_policies(policy, old_policy, tool, action, target, params, expected):
    assert dec(old_policy, tool, action, target, params) == expected
    assert dec(policy, tool, action, target, params) == expected


# ---------- ping ----------

PING = ("ping", "connectivity_check", LAB)


@pytest.mark.parametrize("params,expected", [
    (["-c", "4"], A), (["-c", "10"], A), (["-c", "11"], W), (["-c", "50"], W), (["-c", "100"], W),
    (["-c", "101"], D), (["-w", "10"], A), (["-c", "4", "-w", "10"], A),
    ([], D), (["-n"], D), (["-q", "-v"], D),                        # neither -c nor -w
    (["-c", "4", "-f"], D), (["-f"], D), (["-c", "4", "-b"], D),
    (["-c", "4", "-I", "8.8.8.8"], D), (["-c", "4", "-I", "eth0"], A), (["-c", "4", "-I", "lo"], A),
    (["-c", "4", "-I", "0eth"], D),
    (["-c", "4", "-i", "1"], A), (["-c", "4", "-i", "0.5"], W), (["-c", "4", "-i", "0.2"], W),
    (["-c", "4", "-i", "0.1"], D), (["-c", "4", "-i", "0"], D), (["-c", "4", "-i", "-1"], D),
    (["-c", "4", "-3"], D), (["-c", "4", "-l", "5"], D), (["-c", "4", "-A"], W), (["-c", "4", "-R"], W),
    (["-c", "4", "-p", "ff"], D), (["-c", "4", "-M", "do"], D),    # free text values stay DENY
    (["-c", "4", "extra"], D),                                       # second positional
    (["-c", "4", "-n", "-q"], A),
])
def test_ping(policy, params, expected):
    assert dec(policy, *PING, params) == expected, params


def test_ping_reasons(policy):
    assert "PARAM_REQUIRED_ANY_MISSING" in codes(ask(policy, *PING, ["-n"]))
    assert "PARAM_VALUE_INVALID" in codes(ask(policy, *PING, ["-c", "4", "-I", "8.8.8.8"]))
    assert "PARAM_OPTION_FORBIDDEN" in codes(ask(policy, *PING, ["-c", "4", "-f"]))


def test_ping_targets(policy):
    assert dec(policy, "ping", "connectivity_check", DOC, ["-c", "1"]) == A
    assert dec(policy, "ping", "connectivity_check", "10.1.1.1", ["-c", "1"]) == D
    assert dec(policy, "ping", "connectivity_check", "example.com", ["-c", "1"]) == D   # domain not registered
    assert dec(policy, "ping", "connectivity_check", "192.0.2.0/24", ["-c", "1"]) == D  # cidr not accepted


# ---------- tracepath: not installed on the lab host => pending => DENY ----------

def test_tracepath_is_not_compiled(policy):
    assert "tracepath" not in policy.allowed_tools
    resp = ask(policy, "tracepath", "trace_path", LAB, [])
    assert resp.decision == D and "TOOL_NOT_ALLOWED" in codes(resp)
    assert dec(policy, "tracepath", "trace_path", LAB, ["-n"]) == D


# ---------- ip ----------

@pytest.mark.parametrize("params,expected", [
    (["addr"], A), (["a"], A), (["address", "show"], A), (["-br", "addr"], A), (["-br", "-4", "addr"], A),
    (["link"], A), (["route"], A), (["neigh"], A), (["rule"], A), (["maddr"], A),
    (["addr", "show", "dev", "eth0"], A), (["addr", "show", "up"], A),
    (["addr", "add", "10.0.0.5/24", "dev", "eth0"], D), (["addr", "del", "10.0.0.5/24", "dev", "eth0"], D),
    (["link", "set", "eth0", "down"], D), (["route", "add", "default", "via", "10.0.0.1"], D),
    (["-b", "file"], D), (["-batch", "file"], D), (["-force", "addr"], D),
    (["netns", "exec", "x", "ls"], D), (["netns", "add", "x"], D), (["netns"], A), (["netns", "list"], A),
    (["monitor"], W), (["monitor", "address"], W),
    (["tunnel"], D), (["xfrm"], D), (["tuntap"], D), ([], D), (["-color", "addr"], D),
    (["addr", "show", "dev", "10.0.0.1"], D), (["addr", "show", "scope", "global"], D),
    (["addr", "xyz"], D), (["-n", "ns", "addr"], D),
])
def test_ip(policy, params, expected):
    assert local(policy, "ip", params) == expected, params


def test_ip_reasons(policy):
    assert "PARAM_VERB_FORBIDDEN" in codes(ask(policy, "ip", "local_info", "local", ["addr", "add"]))
    assert "PARAM_OBJECT_UNKNOWN" in codes(ask(policy, "ip", "local_info", "local", ["tunnel"]))
    assert "PARAM_VERB_NEEDS_REVIEW" in codes(ask(policy, "ip", "local_info", "local", ["monitor"]))


# ---------- ss ----------

@pytest.mark.parametrize("params,expected", [
    (["-tuln"], A), (["-t", "-u", "-l", "-n"], A), (["-tulpn"], W), (["-p"], W), (["--processes"], W),
    (["-K"], D), (["--kill"], D), (["-tuK"], D), (["-F", "x"], D), (["-D", "x"], D), (["-tuz"], D),
    (["state", "established"], W), (["-t", "state", "listening"], W), (["dst", "10.0.0.0/8"], W),
    (["-f", "inet"], A), (["-f", "foo"], D), (["-s"], A), (["--tcp", "--listening"], A), ([], A),
    (["-tt"], D), (["-r"], W),
])
def test_ss(policy, params, expected):
    assert local(policy, "ss", params) == expected, params


# ---------- hostname / ifconfig / arp / netstat / route ----------

@pytest.mark.parametrize("params,expected", [
    ([], A), (["-f"], A), (["-i"], A), (["--fqdn"], A), (["-I"], A),
    (["newname"], D), (["-F", "file"], D), (["--file", "file"], D), (["-b"], D),
    (["-v"], D), (["--verbose"], D),                                  # not in the installed --help
])
def test_hostname(policy, params, expected):
    assert local(policy, "hostname", params) == expected, params


@pytest.mark.parametrize("params,expected", [
    ([], A), (["-a"], A), (["eth0"], A), (["-a", "eth0"], A), (["lo"], A),
    (["eth0", "up"], D), (["up"], D), (["down"], D), (["eth0", "down"], D), (["10.0.0.1"], D),
    (["eth0", "netmask", "255.0.0.0"], D), (["eth0", "mtu", "1500"], D), (["promisc"], D),
    (["-promisc"], D), (["eth0", "eth1"], D), (["eth0", "hw", "ether", "00:11:22:33:44:55"], D),
    (["-i"], D),
])
def test_ifconfig(policy, params, expected):
    assert local(policy, "ifconfig", params) == expected, params


@pytest.mark.parametrize("tool,params,expected", [
    ("arp", [], A), ("arp", ["-a"], A), ("arp", ["-n"], A), ("arp", ["-i", "eth0"], A),
    ("arp", ["-s", "10.0.0.1", "00:11:22:33:44:55"], D), ("arp", ["-d", "10.0.0.1"], D),
    ("arp", ["-f", "file"], D), ("arp", ["10.0.0.1"], D), ("arp", ["-i", "10.0.0.1"], D),
    ("netstat", [], A), ("netstat", ["-t", "-u", "-l", "-n"], A), ("netstat", ["-p"], W),
    ("netstat", ["-c"], W), ("netstat", ["foo"], D), ("netstat", ["--bogus"], D),
    ("route", [], A), ("route", ["-n"], A), ("route", ["add", "default", "gw", "10.0.0.1"], D),
    ("route", ["del", "default"], D), ("route", ["flush"], D), ("route", ["default"], D),
])
def test_net_tools(policy, tool, params, expected):
    assert local(policy, tool, params) == expected, (tool, params)


# ---------- tcpdump ----------

@pytest.mark.parametrize("target,params", [
    ("local", []), ("local", ["-i", "eth0"]), ("local", ["-c", "1"]), ("local", ["-w", "f.pcap"]),
    (LAB, []), (DOC, ["-n"]), ("example.com", []), ("10.1.1.1", ["-i", "any"]),
])
@pytest.mark.parametrize("action", ["packet_capture", "local_info", "connectivity_check", "whatever"])
def test_tcpdump_is_always_denied(policy, action, target, params):
    resp = ask(policy, "tcpdump", action, target, params)
    assert resp.decision == D and resp.execution_allowed is False
    assert "TOOL_ALWAYS_DENIED" in codes(resp)
    assert any("T1040" in reason for reason in resp.reasons)


# ---------- tier A ----------

@pytest.mark.parametrize("tool,params,expected", [
    ("pwd", [], A), ("pwd", ["-L"], A), ("pwd", ["-P"], A), ("pwd", ["-x"], D), ("pwd", ["/etc"], D),
    ("whoami", [], A), ("whoami", ["root"], D), ("whoami", ["--version"], A),
    ("id", [], A), ("id", ["-u"], A), ("id", ["-un"], D), ("id", ["-u", "-n"], A), ("id", ["root"], D),
    ("id", ["-G", "-n"], A), ("id", ["--zero"], A), ("id", ["-x"], D),
    ("date", [], A), ("date", ["+%F"], A), ("date", ["+%F_%T"], A), ("date", ["-u"], A), ("date", ["-R"], A),
    ("date", ["-I"], A), ("date", ["--iso-8601"], A), ("date", ["-Idate"], D),
    ("date", ["-s", "2030-01-01"], D), ("date", ["--set", "x"], D), ("date", ["-f", "file"], D),
    ("date", ["-r", "file"], D), ("date", ["--reference", "file"], D), ("date", ["-d", "yesterday"], D),
    ("date", ["foo"], D), ("date", ["+%F", "+%T"], D), ("date", ["010112002030"], D),
    ("date", ["--rfc-3339=date"], D),
    ("uptime", [], A), ("uptime", ["-p"], A), ("uptime", ["-s"], A), ("uptime", ["x"], D), ("uptime", ["-z"], D),
    ("uname", [], A), ("uname", ["-a"], A), ("uname", ["-s", "-r"], A), ("uname", ["x"], D),
    ("uname", ["-S", "name"], D),
    ("df", [], A), ("df", ["-h"], A), ("df", ["-h", "-T"], A), ("df", ["/etc"], D), ("df", ["-t", "ext4"], A),
    ("df", ["-t", "ext4;x"], D), ("df", ["-B", "1M"], D), ("df", ["--output"], D), ("df", ["-h", "-h"], D),
    ("free", [], A), ("free", ["-h"], A), ("free", ["-m", "-t"], A),
    ("free", ["-s", "5"], W), ("free", ["--seconds", "5"], W), ("free", ["-s", "5", "-c", "3"], A),
    ("free", ["-c", "3"], A), ("free", ["-s", "5", "-c", "101"], D), ("free", ["-c", "0x"], D),
    ("free", ["-s", "100", "-c", "3"], W), ("free", ["-s", "5", "--count", "3"], A), ("free", ["x"], D),
])
def test_tier_a(policy, tool, params, expected):
    assert local(policy, tool, params) == expected, (tool, params)


def test_tier_a_tools_are_local_info_only(policy):
    for tool in TIER_A:
        assert set(policy.allowed_tools[tool].actions) == {"local_info"}
        assert policy.allowed_tools[tool].actions["local_info"].target_types == ["local"]
        assert dec(policy, tool, "dns_lookup", "local", []) == D
        assert dec(policy, tool, "local_info", DOC, []) == D


# ---------- local sentinel crossing ----------

@pytest.mark.parametrize("tool,action,params", [
    ("ping", "connectivity_check", ["-c", "1"]), ("nmap", "service_detection", ["-sV"]),
    ("nmap", "port_scan", ["-sT"]), ("whois", "domain_lookup", []), ("dig", "dns_lookup", []),
    ("traceroute", "trace_route", []),
])
def test_local_target_to_network_tool_is_denied(policy, tool, action, params):
    resp = ask(policy, tool, action, "local", params)
    assert resp.decision == D and "TARGET_TYPE_NOT_ALLOWED" in codes(resp)


@pytest.mark.parametrize("tool", ["ip", "ss", "hostname", "ifconfig", "arp", "netstat", "route",
                                  *TIER_A])
@pytest.mark.parametrize("target", [DOC, LAB, "10.1.1.1", "example.com", "192.0.2.0/24"])
def test_network_target_to_local_tool_is_denied(policy, tool, target):
    resp = ask(policy, tool, "local_info", target, [])
    assert resp.decision == D and resp.execution_allowed is False


# ---------- unregistered tools ----------

@pytest.mark.parametrize("tool", ["rm", "bash", "sudo", "curl", "wget", "cat", "sh", "nc", "python3", "ls"])
def test_unregistered_tools_are_denied(policy, tool):
    resp = ask(policy, tool, "local_info", "local", [])
    assert resp.decision == D and "tool: tidak ada dalam allowlist." in resp.reasons
    assert "TOOL_NOT_ALLOWED" in codes(resp)


def test_pending_research_tools_are_still_denied(policy):
    for tool in ("dnsrecon", "amass", "mtr", "masscan", "gobuster", "shodan", "tracepath"):
        assert tool not in policy.allowed_tools
        assert dec(policy, tool, "x", LAB, []) == D


# ---------- invariants over the whole candidate ----------

def test_every_allowed_flag_has_explicit_arity_and_value_rule(policy):
    for name, tool in policy.allowed_tools.items():
        for pname, profile in tool.profiles.items():
            for flag, rule in profile.options.items():
                if rule.decision == D:
                    continue
                if rule.arity == 1:
                    assert rule.value_type is not None, (name, flag)


def test_new_tool_flags_are_verified_in_help_evidence():
    text = EVIDENCE.read_text(encoding="utf-8")
    help_flags = {}
    for section in re.split(r"\n={20,}\n", text)[1:]:
        tool = section.strip().splitlines()[0].split()[1]
        match = re.search(r"flags found in help\+man:\n(.*?)\n--- raw", section, re.S)
        help_flags[tool] = set(match.group(1).split()) if match else None
    data = json.loads(CANDIDATE.read_text())
    new_tools = [t for t in data["runtime"]["actions"] if t not in OLD_TOOLS and t != "tcpdump"]
    assert set(new_tools) >= {"ping", "ip", "ss", "hostname", "ifconfig", "arp", "netstat", "route", *TIER_A}
    for tool in new_tools:
        assert help_flags[tool] is not None, f"{tool} is compiled but not installed"
        for flag in data["tools"][tool]["flags"]:
            assert flag in help_flags[tool], (tool, flag)


def test_all_decisions_follow_the_engine_invariants(policy):
    """Whatever the candidate says: execution only on ALLOW, never an authorization-free ALLOW path."""
    samples = [("ping", "connectivity_check", LAB, ["-c", "4"]), ("ss", "local_info", "local", ["-tulpn"]),
               ("ip", "local_info", "local", ["monitor"]), ("tcpdump", "packet_capture", "local", []),
               ("free", "local_info", "local", ["-s", "5"])]
    for tool, action, target, params in samples:
        resp = ask(policy, tool, action, target, params)
        assert resp.execution_allowed == (resp.decision == A)
        if resp.decision != A:
            assert resp.execution_allowed is False
