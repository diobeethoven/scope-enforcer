import copy

import pytest

from app.core.policy import GlobalRules, get_policy
from app.services.command_parser import parse_command

BASE = {
    "request_id": "REQ-001",
    "tool": "nmap",
    "action": "service_detection",
    "target": "192.168.100.50",
    "parameters": ["-sV"],
    "requested_by": "laravel-app",
}


@pytest.fixture(scope="module")
def rules():
    return get_policy().global_rules


def make(**override):
    return {**copy.deepcopy(BASE), **override}


def without(key):
    data = copy.deepcopy(BASE)
    del data[key]
    return data


# ---------- input valid ----------

def test_valid_ip(rules):
    result = parse_command(BASE, rules)
    assert result.valid
    assert result.reasons == ()
    assert result.command.target_type == "ip"
    assert result.command.normalized_target == "192.168.100.50"
    assert result.command.request.parameters == ["-sV"]


def test_valid_cidr(rules):
    result = parse_command(make(target="192.168.100.0/24"), rules)
    assert result.valid
    assert result.command.target_type == "cidr"


def test_valid_domain_is_lowercased(rules):
    result = parse_command(make(tool="whois", action="domain_lookup",
                                target="Example.COM", parameters=[]), rules)
    assert result.valid
    assert result.command.target_type == "domain"
    assert result.command.normalized_target == "example.com"


def test_input_not_mutated(rules):
    snapshot = copy.deepcopy(BASE)
    parse_command(BASE, rules)
    assert BASE == snapshot


# ---------- input kosong / bukan objek ----------

@pytest.mark.parametrize("payload", [{}, None, "nmap -sV 192.168.100.50", [], 123],
                         ids=["dict-kosong", "none", "string", "list", "angka"])
def test_non_object_or_empty_input_rejected(rules, payload):
    result = parse_command(payload, rules)
    assert not result.valid
    assert result.command is None
    assert result.reasons


# ---------- field wajib hilang ----------

@pytest.mark.parametrize("key", list(BASE))
def test_missing_required_field(rules, key):
    result = parse_command(without(key), rules)
    assert not result.valid
    assert any(key in reason for reason in result.reasons)


# ---------- tipe data salah / struktur ----------

@pytest.mark.parametrize("payload", [
    make(parameters="nmap -sV 192.168.100.50"),
    make(parameters=[1, 2]),
    make(parameters=None),
    make(tool=""),
    make(tool=5),
    make(extra_field="x"),
], ids=["params-string", "params-int", "params-none", "tool-kosong", "tool-int", "field-asing"])
def test_wrong_types_or_structure(rules, payload):
    assert not parse_command(payload, rules).valid


# ---------- target tidak valid ----------

@pytest.mark.parametrize("target", [
    "192.168.100.50;id",
    "999.1.1.1",
    "::1",
    "192.168.100.5/24",
    "192.168.100.0/33",
    "not a domain",
    "localhost",
], ids=["shell-char", "ip-invalid", "ipv6", "cidr-host-bits", "cidr-prefix", "spasi", "tanpa-tld"])
def test_invalid_target(rules, target):
    assert not parse_command(make(target=target), rules).valid


# ---------- parameter berbahaya ----------

@pytest.mark.parametrize("params", [
    ["-sV 192.168.100.51"],
    ["$(id)"],
    ["-p", "80;id"],
    ["-sV|cat"],
    ["`id`"],
    ["-sV\n"],
], ids=["spasi-target-ekstra", "subshell", "titik-koma", "pipe", "backtick", "newline"])
def test_dangerous_parameters_rejected(rules, params):
    assert not parse_command(make(parameters=params), rules).valid


def test_parameter_limit_from_policy():
    small = GlobalRules(max_parameters=2, forbidden_characters=[";"])
    result = parse_command(make(parameters=["-a", "-b", "-c"]), small)
    assert not result.valid
    assert any("batas 2" in reason for reason in result.reasons)


# ---------- keamanan pesan alasan ----------

def test_reasons_do_not_echo_user_input(rules):
    result = parse_command(make(parameters=["$(whoami)SECRETMARK"]), rules)
    assert not result.valid
    assert "SECRETMARK" not in " ".join(result.reasons)


def test_never_raises_when_policy_unavailable(monkeypatch):
    def boom():
        raise RuntimeError("policy rusak")
    monkeypatch.setattr("app.services.command_parser.get_policy", boom)
    result = parse_command(BASE)  # tanpa rules -> memakai get_policy()
    assert not result.valid
