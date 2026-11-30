"""
End-to-end tests (API + validators) against the PROPOSED v2 policy data.

The proposed file is compiled in memory, its allowed_targets are replaced by test
targets, and the result is injected into the engine. Nothing is applied to the
real policy, `.env` or `/opt`. Once the administrator applies the proposal, these
tests keep holding unchanged.
"""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes
from app.core.config import get_settings
from app.core.policy import PolicyError, ScopePolicy, load_policy
from app.core.policy_v2 import compile_v2
from app.core.signing import verify_authorization
from app.services import decision_engine, history_logger

ROOT = Path(__file__).resolve().parent.parent
PROPOSED = ROOT / "policy_v2" / "proposed" / "scope_rules.v2.proposed.json"
SECRET = get_settings().api_secret.get_secret_value()
AUTH = {"Authorization": f"Bearer {SECRET}"}
URL = "/api/v1/validate"
IP, NET, DOMAIN = "192.168.100.50", "10.1.0.0/16", "lab.example.com"
RESPONSE_FIELDS = {"request_id", "decision", "risk_level", "execution_allowed", "reasons",
                   "validation", "policy_version", "authorization",
                   "reason_details", "checks", "profile_id", "policy_sha256"}


def raw():
    return json.loads(PROPOSED.read_text(encoding="utf-8"))


def build(targets):
    data = compile_v2(raw())
    data["allowed_targets"] = targets
    return ScopePolicy.model_validate(data)


@pytest.fixture
def make_client(tmp_path, monkeypatch):
    log = tmp_path / "history.jsonl"
    monkeypatch.setattr(history_logger, "get_settings", lambda: SimpleNamespace(history_log_path=log))

    def factory(targets):
        policy = build(targets)
        monkeypatch.setattr(decision_engine, "get_policy", lambda: policy)
        monkeypatch.setattr(routes, "get_policy", lambda: policy)
        app = FastAPI()
        app.include_router(routes.router)
        return TestClient(app, raise_server_exceptions=False), policy

    return factory


@pytest.fixture
def client(make_client):
    c, policy = make_client([{"type": "ip", "value": IP}, {"type": "cidr", "value": NET},
                             {"type": "domain", "value": DOMAIN}])
    c.policy = policy
    return c


def cmd(tool, action, target, params, rid="REQ-1"):
    return {"request_id": rid, "tool": tool, "action": action, "target": target,
            "parameters": params, "requested_by": "laravel-app"}


def ask(client, **kw):
    response = client.post(URL, content=json.dumps(cmd(**kw)).encode(), headers=AUTH)
    assert response.status_code == 200
    return response.json()


NMAP = dict(tool="nmap", action="service_detection")

# ---------- required matrix: decision per case ----------

CASES = [
    # id, kwargs, expected decision
    ("allow-basic", dict(**NMAP, target=IP, params=["-sV", "-p", "80,443"]), "ALLOW"),
    ("allow-cidr", dict(**NMAP, target="10.1.2.0/24", params=["-sV", "-p", "80"]), "ALLOW"),
    ("unknown-flag", dict(**NMAP, target=IP, params=["-sV", "--bogus"]), "DENY"),
    ("unknown-value-enum", dict(**NMAP, target=IP, params=["-sV", "-T", "9"]), "DENY"),
    ("unknown-value-text", dict(**NMAP, target=IP, params=["-sV", "--host-timeout", "30s"]), "DENY"),
    ("arity-missing-value", dict(**NMAP, target=IP, params=["-sV", "-p"]), "DENY"),
    ("arity-extra-value", dict(**NMAP, target=IP, params=["-sV", "80"]), "DENY"),
    ("glued-p80", dict(**NMAP, target=IP, params=["-sV", "-p80"]), "DENY"),
    ("glued-T4", dict(**NMAP, target=IP, params=["-sV", "-T4"]), "DENY"),
    ("positional", dict(**NMAP, target=IP, params=["-sV", "10.1.1.1"]), "DENY"),
    ("duplicate-flag", dict(**NMAP, target=IP, params=["-sV", "-sV"]), "DENY"),
    ("missing-required-sV", dict(**NMAP, target=IP, params=["-p", "80"]), "DENY"),
    ("T4-warning", dict(**NMAP, target=IP, params=["-sV", "-T", "4"]), "WARNING"),
    ("T5-deny", dict(**NMAP, target=IP, params=["-sV", "-T", "5"]), "DENY"),
    ("ports-1000", dict(**NMAP, target=IP, params=["-sV", "-p", "1-1000"]), "ALLOW"),
    ("ports-1001", dict(**NMAP, target=IP, params=["-sV", "-p", "1-1001"]), "WARNING"),
    ("ports-5000", dict(**NMAP, target=IP, params=["-sV", "-p", "1-5000"]), "WARNING"),
    ("ports-5001", dict(**NMAP, target=IP, params=["-sV", "-p", "1-5001"]), "DENY"),
    ("ports-range-over", dict(**NMAP, target=IP, params=["-sV", "-p", "1-500,501-5001"]), "DENY"),
    ("ports-all", dict(**NMAP, target=IP, params=["-sV", "-p", "1-65535"]), "DENY"),
    ("ports-dash", dict(**NMAP, target=IP, params=["-sV", "-p-"]), "DENY"),
    ("unknown-action", dict(tool="nmap", action="exploit", target=IP, params=["-sV"]), "DENY"),
    ("unregistered-tool", dict(tool="sqlmap", action="service_detection", target=IP, params=["-sV"]), "DENY"),
    ("dig-to-ip", dict(tool="dig", action="dns_lookup", target=IP, params=[]), "DENY"),
    ("dig-domain", dict(tool="dig", action="dns_lookup", target=DOMAIN, params=["-t", "MX"]), "ALLOW"),
    ("dig-reverse", dict(tool="dig", action="dns_lookup", target=DOMAIN, params=["-x"]), "DENY"),
    ("dig-axfr-type", dict(tool="dig", action="dns_lookup", target=DOMAIN, params=["-t", "AXFR"]), "DENY"),
    ("dig-at-server", dict(tool="dig", action="dns_lookup", target=DOMAIN, params=["@8.8.8.8"]), "DENY"),
    ("dig-other-name", dict(tool="dig", action="dns_lookup", target=DOMAIN, params=["-q", "evil.example.org"]), "DENY"),
    ("host-to-ip", dict(tool="host", action="dns_lookup", target=IP, params=[]), "DENY"),
    ("nslookup-plain", dict(tool="nslookup", action="dns_lookup", target=DOMAIN, params=[]), "ALLOW"),
    ("nslookup-type", dict(tool="nslookup", action="dns_lookup", target=DOMAIN, params=["-type=MX"]), "DENY"),
    ("whois-domain", dict(tool="whois", action="domain_lookup", target=DOMAIN, params=[]), "ALLOW"),
    ("whois-ip", dict(tool="whois", action="domain_lookup", target=IP, params=[]), "ALLOW"),
    ("whois-q", dict(tool="whois", action="domain_lookup", target=DOMAIN, params=["-q"]), "DENY"),
    ("traceroute-ip", dict(tool="traceroute", action="trace_route", target=IP, params=["-n"]), "ALLOW"),
    ("port-scan-ok", dict(tool="nmap", action="port_scan", target=IP, params=["-sT", "-p", "80"]), "ALLOW"),
    ("port-scan-missing-required", dict(tool="nmap", action="port_scan", target=IP, params=["-p", "80"]), "DENY"),
    ("out-of-scope-ip", dict(**NMAP, target="203.0.113.7", params=["-sV"]), "DENY"),
    ("cidr-wider-than-scope", dict(**NMAP, target="10.0.0.0/8", params=["-sV"]), "DENY"),
    ("out-of-scope-domain", dict(tool="whois", action="domain_lookup", target="other.example.net", params=[]), "DENY"),
    ("ipv6-target", dict(**NMAP, target="2001:db8::1", params=["-sV"]), "DENY"),
    ("draft-like-tool-masscan-ok-at-most-warning", dict(tool="masscan", action="port_scan", target=IP, params=[]), "WARNING"),
]


@pytest.mark.parametrize("name,kw,expected", CASES, ids=[c[0] for c in CASES])
def test_decision_matrix(client, name, kw, expected):
    assert ask(client, **kw)["decision"] == expected


@pytest.mark.parametrize("flag", ["-oN", "-oX", "-oG", "-oA", "-oS", "--append-output"])
def test_every_nmap_file_write_flag_denied(client, flag):
    params = ["-sV", flag] if flag == "--append-output" else ["-sV", flag, "out"]
    assert ask(client, **NMAP, target=IP, params=params)["decision"] == "DENY"


@pytest.mark.parametrize("flag", ["-iL", "--excludefile", "--script-args-file", "--resume",
                                  "--servicedb", "--versiondb", "--datadir"])
def test_every_nmap_file_read_flag_denied(client, flag):
    assert ask(client, **NMAP, target=IP, params=["-sV", flag, "x"])["decision"] == "DENY"


def test_write_flags_denied_on_every_active_tool(client):
    for name, tool in client.policy.allowed_tools.items():
        action = next(iter(tool.actions))
        for flag in ("-oN", "-oX", "-oG", "-oA", "-oS", "--append-output"):
            if flag in tool.profiles[tool.actions[action].profile].options:
                rule = tool.profiles[tool.actions[action].profile].options[flag]
                assert rule.decision.value == "DENY", (name, flag)


# ---------- targets ----------

def test_empty_allowed_targets_denies_everything(make_client):
    c, _ = make_client([])
    for kw in (dict(**NMAP, target=IP, params=["-sV"]),
               dict(tool="whois", action="domain_lookup", target=DOMAIN, params=[]),
               dict(tool="dig", action="dns_lookup", target=DOMAIN, params=[])):
        body = ask(c, **kw)
        assert body["decision"] == "DENY" and body["execution_allowed"] is False
        assert body["validation"]["target_valid"] is False
        assert body["authorization"] is None


def test_domain_without_registered_domain_denied(make_client):
    c, _ = make_client([{"type": "ip", "value": IP}])
    assert ask(c, tool="whois", action="domain_lookup", target=DOMAIN, params=[])["decision"] == "DENY"


def test_cidr_wider_than_16_rejected_when_loading():
    data = compile_v2(raw())
    data["allowed_targets"] = [{"type": "cidr", "value": "10.0.0.0/15"}]
    with pytest.raises(ValueError):
        ScopePolicy.model_validate(data)


def test_ipv6_rejected_when_loading():
    data = compile_v2(raw())
    data["allowed_targets"] = [{"type": "ip", "value": "2001:db8::1"}]
    with pytest.raises(ValueError):
        ScopePolicy.model_validate(data)


# ---------- policy files fail closed ----------

def test_invalid_policy_makes_loader_fail(tmp_path):
    data = raw()
    data["runtime"]["default_policy"] = "ALLOW"
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_health_is_503_when_policy_cannot_load(tmp_path, monkeypatch):
    def broken():
        raise PolicyError("rusak")
    monkeypatch.setattr(routes, "get_policy", broken)
    app = FastAPI()
    app.include_router(routes.router)
    response = TestClient(app, raise_server_exceptions=False).get("/health")
    assert response.status_code == 503 and response.json() == {"status": "unavailable"}


# ---------- API contract unchanged ----------

def test_response_contract_and_authorization_only_on_allow(client):
    seen = set()
    for name, kw, expected in CASES:
        body = ask(client, **kw)
        assert set(body) == RESPONSE_FIELDS, name
        assert set(body["validation"]) == {"command_valid", "target_valid", "tool_valid", "parameters_valid"}
        assert body["execution_allowed"] is (body["decision"] == "ALLOW"), name
        assert (body["authorization"] is not None) is (body["decision"] == "ALLOW"), name
        if body["decision"] == "ALLOW":
            assert body["risk_level"] == "LOW" and body["reasons"] == [], name
        elif body["decision"] == "WARNING":
            assert body["risk_level"] == "MEDIUM", name
        else:
            assert body["risk_level"] == "HIGH", name
        seen.add(body["decision"])
    assert seen == {"ALLOW", "WARNING", "DENY"}


def test_signature_of_allow_verifies(client):
    kw = dict(**NMAP, target="10.1.2.0/24", params=["-sV", "-p", "80"])
    body = ask(client, **kw)
    assert body["decision"] == "ALLOW"
    assert body["policy_version"] == "2.0.0"
    assert verify_authorization(body["authorization"], "REQ-1", "nmap", "service_detection",
                                "10.1.2.0/24", ["-sV", "-p", "80"], "2.0.0")
    # bound to the checked command: any change must fail verification
    assert not verify_authorization(body["authorization"], "REQ-1", "nmap", "service_detection",
                                    "10.1.2.0/24", ["-sV", "-p", "81"], "2.0.0")
    assert not verify_authorization(body["authorization"], "REQ-1", "nmap", "port_scan",
                                    "10.1.2.0/24", ["-sV", "-p", "80"], "2.0.0")


def test_decisions_are_logged_with_policy_version(client, tmp_path):
    ask(client, **NMAP, target=IP, params=["-sV"])
    ask(client, **NMAP, target=IP, params=["-sV", "-T", "5"])
    lines = (tmp_path / "history.jsonl").read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    assert [r["decision"] for r in records] == ["ALLOW", "DENY"]
    assert {r["policy_version"] for r in records} == {"2.0.0"}
    assert "authorization" not in json.dumps(records)


def test_proposal_data_not_mutated_by_compile():
    data = raw()
    before = copy.deepcopy(data)
    compile_v2(data)
    assert data == before
