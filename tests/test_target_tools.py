"""Per-target tool restriction (`tools` on a target rule)."""

import pytest

from app.core.ceiling import check_within, load_ceiling
from app.core.policy import ScopePolicy, TargetRule
from app.core.policy_file import PolicyFileError, validate_document
from app.core.policy_v2 import compile_v2
from app.services.decision_engine import evaluate
from tests.policy_store_helpers import CEILING, STD2, doc

ONLY_PING = ["ping"]


def compiled(targets) -> ScopePolicy:
    data = doc(STD2)
    data["engagement"]["allowed_targets"] = targets
    return ScopePolicy.model_validate(compile_v2(data))


def run(policy, tool, action, target, parameters):
    return evaluate({"request_id": "T1", "tool": tool, "action": action, "target": target,
                     "parameters": parameters, "requested_by": "test"}, policy).response


def ip(value, tools=None):
    return {"type": "ip", "value": value, **({"tools": tools} if tools else {})}


def domain(value, tools=None, sub=False):
    return {"type": "domain", "value": value, "include_subdomains": sub,
            **({"tools": tools} if tools else {})}


def test_listed_tool_is_allowed_and_other_tool_is_denied():
    policy = compiled([ip("10.99.99.1", ONLY_PING)])
    assert run(policy, "ping", "connectivity_check", "10.99.99.1", ["-c", "1"]).decision.value == "ALLOW"
    denied = run(policy, "nmap", "port_scan", "10.99.99.1", ["-p", "80"])
    assert denied.decision.value == "DENY"
    assert denied.validation.target_valid is False
    assert "TARGET_OUT_OF_SCOPE" in [d.code for d in denied.reason_details]


def test_target_without_list_is_unchanged():
    policy = compiled([ip("10.99.99.1")])
    assert run(policy, "nmap", "port_scan", "10.99.99.1", ["-p", "80"]).decision.value == "ALLOW"


def test_domain_restriction():
    policy = compiled([domain("example.test", ["dig"])])
    assert run(policy, "dig", "dns_lookup", "example.test", []).decision.value == "ALLOW"
    assert run(policy, "whois", "domain_lookup", "example.test", []).decision.value == "DENY"


@pytest.mark.parametrize("targets", [
    [{"type": "cidr", "value": "10.99.99.0/24"}, ip("10.99.99.1", ONLY_PING)],
    [ip("10.99.99.1", ONLY_PING), ip("10.99.99.1")],
])
def test_strictest_rule_wins(targets):
    assert run(compiled(targets), "nmap", "port_scan", "10.99.99.1", ["-p", "80"]).decision.value == "DENY"


def test_cidr_containing_a_restricted_address_is_restricted():
    policy = compiled([{"type": "cidr", "value": "10.99.99.0/24"}, ip("10.99.99.1", ONLY_PING)])
    response = run(policy, "nmap", "port_scan", "10.99.99.0/30", ["-p", "80"])
    assert response.validation.target_valid is False


@pytest.mark.parametrize("tools", [[], ["NOT A TOOL"]])
def test_empty_or_invalid_list_is_rejected(tools):
    data = doc(STD2)
    data["engagement"]["allowed_targets"] = [{**ip("10.99.99.1"), "tools": tools}]
    with pytest.raises(PolicyFileError):
        validate_document(data, for_store=True)


@pytest.mark.parametrize("space, target, ok", [
    (ip("10.99.99.1", ["ping", "dig"]), ip("10.99.99.1", ONLY_PING), True),
    (ip("10.99.99.1", ONLY_PING), ip("10.99.99.1", ONLY_PING), True),
    (ip("10.99.99.1", ONLY_PING), ip("10.99.99.1"), False),
    (ip("10.99.99.1", ONLY_PING), ip("10.99.99.1", ["ping", "nmap"]), False),
    (ip("10.99.99.1"), ip("10.99.99.1", ONLY_PING), True),
])
def test_ceiling_never_lets_a_profile_loosen_the_restriction(space, target, ok):
    ceiling, cpolicy = load_ceiling(CEILING)
    ceiling = ceiling.model_copy(update={"target_space": [space]})
    codes = [v.code for v in check_within(compiled([target]), ceiling, cpolicy)]
    assert ("TARGET_TOOLS" not in codes) is ok


def test_overlap_of_domain_rules():
    wide = TargetRule.model_validate(domain("example.test", sub=True))
    narrow = TargetRule.model_validate(domain("a.example.test"))
    assert wide.overlaps(narrow) and narrow.overlaps(wide)
    assert not narrow.overlaps(TargetRule.model_validate(domain("b.example.test")))
