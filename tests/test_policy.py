import copy
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core import policy as policy_module
from app.core.config import get_settings
from app.core.policy import PolicyError, ScopePolicy, get_policy, load_policy
from app.main import create_app
from app.schemas.response_schema import Decision, RiskLevel
from app.services.decision_engine import evaluate

COMMAND = {
    "request_id": "REQ-001",
    "tool": "nmap",
    "action": "service_detection",
    "target": "192.168.100.50",
    "parameters": ["-sV"],
    "requested_by": "laravel-app",
}


def real_data():
    return json.loads(get_settings().scope_rules_path.read_text(encoding="utf-8"))


def mutate(fn):
    data = copy.deepcopy(real_data())
    fn(data)
    return data


def nmap_profile(d):
    return d["allowed_tools"]["nmap"]["profiles"]["service_detection"]


def nmap_action(d):
    return d["allowed_tools"]["nmap"]["actions"]["service_detection"]


@pytest.fixture
def fresh_policy_cache():
    get_policy.cache_clear()
    yield
    get_policy.cache_clear()


def point_policy_to(monkeypatch, path):
    monkeypatch.setattr(
        policy_module, "get_settings", lambda: SimpleNamespace(scope_rules_path=path)
    )


# ---------- kebijakan tidak aman / cacat harus ditolak ----------

BAD_POLICIES = [
    pytest.param(lambda d: d.update(default_policy="ALLOW"), id="default-allow"),
    pytest.param(lambda d: d.update(typo_field=1), id="field-asing"),
    pytest.param(lambda d: d.update(allowed_tools={}), id="tools-kosong"),
    pytest.param(lambda d: d["allowed_targets"].append({"type": "cidr", "value": "10.0.0.0/8"}), id="cidr-terlalu-luas"),
    pytest.param(lambda d: d["allowed_targets"].append({"type": "cidr", "value": "192.168.100.5/24"}), id="cidr-bit-host"),
    pytest.param(lambda d: d["allowed_targets"].append({"type": "ip", "value": "999.1.1.1"}), id="ip-invalid"),
    pytest.param(lambda d: d["allowed_targets"].append({"type": "ip", "value": "::1"}), id="ipv6"),
    pytest.param(lambda d: d["allowed_targets"].append({"type": "ip", "value": "1.2.3.4", "include_subdomains": True}), id="subdomain-pada-ip"),
    pytest.param(lambda d: d["allowed_targets"].append({"type": "domain", "value": "*.example.com"}), id="domain-wildcard"),
    pytest.param(lambda d: d["allowed_targets"].append({"type": "domain", "value": "Example.com"}), id="domain-huruf-besar"),
    pytest.param(lambda d: d["risk_policy"].update(HIGH="ALLOW"), id="high-allow"),
    pytest.param(lambda d: d["risk_policy"].update(HIGH="WARNING"), id="high-warning"),
    pytest.param(lambda d: d["risk_policy"].update(MEDIUM="ALLOW"), id="medium-allow"),
    pytest.param(lambda d: d["risk_policy"].pop("HIGH"), id="risk-high-hilang"),
    pytest.param(lambda d: nmap_action(d).update(profile="nope"), id="profile-tidak-ada"),
    pytest.param(lambda d: nmap_profile(d)["required_options"].append("--ghost"), id="required-tidak-didefinisikan"),
    pytest.param(lambda d: nmap_profile(d)["options"]["-sV"].update(decision="DENY"), id="required-berstatus-deny"),
    pytest.param(lambda d: nmap_profile(d)["options"].update({"-x": {"arity": 1, "decision": "ALLOW"}}), id="arity1-tanpa-value-type"),
    pytest.param(lambda d: nmap_profile(d)["options"]["-p"].update(warning_max_ports=5), id="warning-port-lebih-kecil"),
    pytest.param(lambda d: nmap_profile(d).update(max_duration_seconds=0), id="durasi-nol"),
    pytest.param(lambda d: nmap_profile(d).update(max_duration_seconds=99999), id="durasi-terlalu-besar"),
    pytest.param(lambda d: nmap_action(d).update(base_risk="EXTREME"), id="base-risk-invalid"),
]


@pytest.mark.parametrize("fn", BAD_POLICIES)
def test_unsafe_or_malformed_policy_rejected(fn):
    with pytest.raises(ValidationError):
        ScopePolicy.model_validate(mutate(fn))


# ---------- kebijakan asli ----------

def test_real_policy_loads_and_is_safe():
    p = get_policy()
    assert p.default_policy == "DENY"
    assert p.risk_policy[RiskLevel.HIGH] == Decision.DENY
    assert p.risk_policy[RiskLevel.MEDIUM] != Decision.ALLOW
    for tool in p.allowed_tools.values():
        for profile in tool.profiles.values():
            assert profile.allow_positional_arguments is False


@pytest.mark.parametrize("option", ["-oN", "-oX", "-oG", "-oA", "-iL", "-iR", "--resume", "--script-args-file"])
def test_dangerous_nmap_options_are_denied_in_policy(option):
    profile = get_policy().allowed_tools["nmap"].profiles["service_detection"]
    assert profile.options[option].decision == Decision.DENY


def test_policy_supports_all_target_types():
    data = mutate(lambda d: d["allowed_targets"].extend([
        {"type": "cidr", "value": "192.168.100.0/24"},
        {"type": "domain", "value": "example.com", "include_subdomains": True},
    ]))
    assert {t.type for t in ScopePolicy.model_validate(data).allowed_targets} == {"ip", "cidr", "domain"}


# ---------- load_policy: file bermasalah -> PolicyError ----------

@pytest.mark.parametrize("content", [
    "{ bukan json", "", "[]", "null", '{"policy_version": "1.0"}',
], ids=["json-rusak", "kosong", "list", "null", "tidak-lengkap"])
def test_load_policy_rejects_bad_files(tmp_path, content):
    path = tmp_path / "rules.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_load_policy_rejects_non_utf8_file(tmp_path):
    path = tmp_path / "rules.json"
    path.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_load_policy_rejects_missing_file(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "tidak-ada.json")


def test_load_policy_rejects_directory(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(tmp_path)


def test_load_policy_accepts_valid_copy(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(real_data()), encoding="utf-8")
    assert load_policy(path).policy_version == real_data()["policy_version"]


# ---------- kebijakan di-cache; perubahan butuh restart ----------

def test_get_policy_is_cached():
    assert get_policy() is get_policy()


def test_policy_changes_on_disk_need_restart(tmp_path, monkeypatch, fresh_policy_cache):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(real_data()), encoding="utf-8")
    point_policy_to(monkeypatch, path)

    first = get_policy()
    data = real_data()
    data["policy_version"] = "9.9"
    path.write_text(json.dumps(data), encoding="utf-8")

    assert get_policy() is first                      # file berubah, server berjalan: tidak berlaku
    assert get_policy().policy_version == first.policy_version
    get_policy.cache_clear()                          # setara restart
    assert get_policy().policy_version == "9.9"


# ---------- kebijakan rusak -> fail-closed ----------

def test_startup_refuses_invalid_policy_file(tmp_path, monkeypatch, fresh_policy_cache):
    bad = tmp_path / "rules.json"
    bad.write_text("{ bukan json", encoding="utf-8")
    point_policy_to(monkeypatch, bad)
    with pytest.raises(Exception):
        with TestClient(create_app()):
            pass


def test_evaluate_denies_when_policy_file_broken(tmp_path, monkeypatch, fresh_policy_cache):
    bad = tmp_path / "rules.json"
    bad.write_text("{ bukan json", encoding="utf-8")
    point_policy_to(monkeypatch, bad)
    resp = evaluate(COMMAND).response
    assert resp.decision == Decision.DENY
    assert resp.risk_level == RiskLevel.HIGH
    assert resp.execution_allowed is False
