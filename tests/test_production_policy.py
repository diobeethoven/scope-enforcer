"""Pins the decisions of the DEPLOYED policy (policy_v2/scope_rules.v2.json).

Engine tests use the frozen research fixture (tests/fixtures); these tests make
sure the hardening decisions of the production policy are not changed silently.
"""

import pytest

from app.core.policy import load_policy
from app.schemas.response_schema import Decision
from tests.conftest import PROD_FILE

ACTIONS = {
    "whois": {"domain_lookup"},
    "dig": {"dns_lookup"},
    "nslookup": {"dns_lookup"},
    "host": {"dns_lookup"},
    "nmap": {"service_detection", "port_scan"},
    "traceroute": {"trace_route"},
}

# Flags that write or read files, redirect traffic to another host, or cannot be
# checked against allowed_targets. An unknown (absent) flag also counts as DENY.
MUST_BE_DENIED = [
    ("whois", "-h"), ("whois", "-p"), ("whois", "-q"),
    ("dig", "-b"), ("dig", "-x"), ("dig", "-f"),
    ("nmap", "-oN"), ("nmap", "-oX"), ("nmap", "-oG"), ("nmap", "-oA"), ("nmap", "-oS"),
    ("nmap", "--append-output"), ("nmap", "-iL"), ("nmap", "--resume"),
    ("nmap", "--script-args-file"), ("nmap", "-D"), ("nmap", "-S"),
    ("nmap", "--proxies"), ("nmap", "--dns-servers"),
    ("traceroute", "-s"), ("traceroute", "-g"), ("traceroute", "-i"), ("traceroute", "-p"),
]


@pytest.fixture(scope="module")
def policy():
    return load_policy(PROD_FILE)


def _options(policy, tool, action=None):
    t = policy.allowed_tools[tool]
    return t.profiles[action or next(iter(t.actions))].options


def test_version_and_default(policy):
    assert policy.policy_version.startswith("2.0.")
    assert policy.default_policy == "DENY"


def test_only_verified_tools_are_active(policy):
    assert set(policy.allowed_tools) == set(ACTIONS)


@pytest.mark.parametrize("tool", sorted(ACTIONS))
def test_actions_per_tool(policy, tool):
    assert set(policy.allowed_tools[tool].actions) == ACTIONS[tool]


def test_nmap_port_list_limits(policy):
    opt = _options(policy, "nmap", "service_detection")["-p"]
    assert (opt.value_type, opt.arity) == ("port_list", 1)
    assert (opt.max_ports, opt.warning_max_ports) == (1000, 5000)


def test_nmap_required_options(policy):
    t = policy.allowed_tools["nmap"]
    assert t.profiles["service_detection"].required_options == ["-sV"]
    assert t.profiles["port_scan"].required_options == []


@pytest.mark.parametrize("action", ["service_detection", "port_scan"])
def test_nmap_actions_accept_ip_only(policy, action):
    assert list(policy.allowed_tools["nmap"].actions[action].target_types) == ["ip"]


@pytest.mark.parametrize("tool,flag", MUST_BE_DENIED)
def test_flag_is_denied(policy, tool, flag):
    for action in policy.allowed_tools[tool].profiles:
        option = _options(policy, tool, action).get(flag)
        assert option is None or option.decision == Decision.DENY, (tool, action, flag)


def test_aggressive_scan_needs_approval(policy):
    assert _options(policy, "nmap", "service_detection")["-A"].decision == Decision.WARNING


@pytest.mark.parametrize("tool", ["dig", "nslookup", "host"])
def test_dns_tools_do_not_accept_ip_targets(policy, tool):
    assert "ip" not in policy.allowed_tools[tool].actions["dns_lookup"].target_types


def test_unverified_tools_are_not_compiled(policy):
    for name in ("amass", "subfinder", "masscan", "naabu", "gobuster", "theHarvester", "mtr"):
        assert name not in policy.allowed_tools
