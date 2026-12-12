"""Masa berlaku engagement, resolves_to, rantai hash, dan aturan sesi (semua opsional)."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.core import log_chain
from app.core.ceiling import _pin_within
from app.core.policy import ScopePolicy, load_policy
from app.core.policy_file import validate_document
from app.core.policy_v2 import compile_v2
from app.services import target_validator
from app.services.decision_engine import engagement_active, evaluate
from app.services.history_logger import append_record
from app.services.session_guard import SessionGuard

ROOT = Path(__file__).resolve().parent.parent
SOURCE = json.loads((ROOT / "policy_v2" / "scope_rules.v2.json").read_text(encoding="utf-8"))
DOMAIN = "lab.example.test"
KEY = "k" * 40


def policy_with(**engagement) -> ScopePolicy:
    data = json.loads(json.dumps(SOURCE))
    data["engagement"].update(engagement)
    validate_document(data, for_store=False)
    return ScopePolicy.model_validate(compile_v2(data))


def nmap(target="10.99.99.1", request_id="R-1"):
    return {"request_id": request_id, "tool": "nmap", "action": "port_scan", "target": target,
            "parameters": ["-p", "80"], "requested_by": "t"}


def codes(outcome):
    return [d.code for d in outcome.response.reason_details]


# ---------------------------------------------------------------- engagement window

@pytest.mark.parametrize("window", [{"valid_until": "2000-01-01T00:00:00Z"},
                                    {"valid_from": "2999-01-01T00:00:00Z"}])
def test_outside_engagement_window_is_denied(window):
    outcome = evaluate(nmap(), policy_with(**window))
    assert outcome.response.decision.value == "DENY"
    assert "ENGAGEMENT_NOT_ACTIVE" in codes(outcome)


def test_inside_or_without_window_is_unchanged():
    inside = policy_with(valid_from="2000-01-01T00:00:00Z", valid_until="2999-01-01T00:00:00+07:00")
    assert evaluate(nmap(), inside).response.decision.value == "ALLOW"
    assert evaluate(nmap(), policy_with()).response.decision.value == "ALLOW"


def test_window_end_is_exclusive():
    policy = policy_with(valid_until="2030-01-01T00:00:00Z")
    assert not engagement_active(policy, datetime(2030, 1, 1, tzinfo=timezone.utc))


@pytest.mark.parametrize("window", [{"valid_until": "2030-01-01T00:00:00"},
                                    {"valid_from": "2030-01-02T00:00:00Z", "valid_until": "2030-01-01T00:00:00Z"}])
def test_bad_window_is_rejected(window):
    with pytest.raises(ValueError):
        policy_with(**window)


# ---------------------------------------------------------------- resolves_to

PINNED = [{"type": "domain", "value": DOMAIN, "resolves_to": ["10.99.99.0/24"]}]


def scan_domain(monkeypatch, answer):
    def fake(_):
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(target_validator, "resolve", fake)
    data = {**nmap(DOMAIN), "tool": "dig", "action": "dns_lookup", "parameters": []}   # nmap: IP only
    return evaluate(data, policy_with(allowed_targets=PINNED))


def test_domain_resolving_inside_scope_is_allowed(monkeypatch):
    assert scan_domain(monkeypatch, ["10.99.99.1"]).response.decision.value == "ALLOW"


@pytest.mark.parametrize("answer", [["8.8.8.8"], ["10.99.99.1", "8.8.8.8"], ["::1"], [], OSError("x"),
                                    TimeoutError()])
def test_domain_resolving_elsewhere_or_not_at_all_is_denied(monkeypatch, answer):
    outcome = scan_domain(monkeypatch, answer)
    assert outcome.response.decision.value == "DENY"
    assert "TARGET_DNS_MISMATCH" in codes(outcome)


def test_resolves_to_only_for_domains():
    with pytest.raises(ValueError):
        policy_with(allowed_targets=[{"type": "ip", "value": "10.0.0.1", "resolves_to": ["10.0.0.0/24"]}])


def test_profile_may_not_drop_or_widen_the_ceiling_pin():
    assert _pin_within(["10.99.99.1/32"], ["10.99.99.0/24"])
    assert not _pin_within(None, ["10.99.99.0/24"])
    assert not _pin_within(["10.0.0.0/8"], ["10.99.99.0/24"])


# ---------------------------------------------------------------- hash chain

def write(path, count):
    for number in range(count):
        append_record({"n": number}, path, KEY)
    return path.read_text().splitlines()


def test_chain_verifies_and_detects_edits(tmp_path):
    lines = write(tmp_path / "h.jsonl", 3)
    assert log_chain.verify_lines(lines, KEY)[0]
    assert not log_chain.verify_lines([lines[0], lines[2]], KEY)[0]                  # removed
    assert not log_chain.verify_lines([lines[0], lines[2], lines[1]], KEY)[0]        # reordered
    assert not log_chain.verify_lines([lines[0].replace('"n":0', '"n":9'), *lines[1:]], KEY)[0]
    assert not log_chain.verify_lines(lines, "x" * 40)[0]
    assert not log_chain.verify_lines([*lines, '{"n":3}'], KEY)[0]                   # unchained insert


def test_chain_starts_after_old_records(tmp_path):
    path = tmp_path / "h.jsonl"
    append_record({"old": True}, path)
    assert path.read_text() == '{"old":true}\n'          # chain off: format unchanged
    assert log_chain.verify_lines(write(path, 2), KEY)[0]


def test_broken_tail_fails_closed(tmp_path):
    path = tmp_path / "h.jsonl"
    path.write_text('{"half":')
    with pytest.raises(Exception):
        append_record({"n": 1}, path, KEY)


# ---------------------------------------------------------------- session rules

class Clock:
    now = 0.0

    def __call__(self):
        return self.now


def guard(clock=None, **limits):
    base = {"window": 600, "max_requests": 30, "max_denials": 5, "max_targets": 5}
    return SessionGuard(clock=clock or Clock(), **{**base, **limits})


@pytest.fixture(scope="module")
def prod():
    return load_policy(ROOT / "policy_v2" / "scope_rules.v2.json")


def run(g, policy, data):
    return g.apply(evaluate(data, policy), "t")


def test_rate_limit_and_window_expiry(prod):
    clock = Clock()
    g = guard(clock, max_requests=1)
    assert run(g, prod, nmap(request_id="A")).response.decision.value == "ALLOW"
    limited = run(g, prod, nmap(request_id="B"))
    assert limited.response.decision.value == "DENY" and "SESSION_RATE_LIMITED" in codes(limited)
    clock.now = 600
    assert run(g, prod, nmap(request_id="C")).response.decision.value == "ALLOW"


def test_replayed_request_id_is_denied(prod):
    g = guard()
    run(g, prod, nmap())
    assert "SESSION_REQUEST_REPLAYED" in codes(run(g, prod, nmap()))


def test_session_only_tightens(prod):
    g = guard(max_denials=1)
    run(g, prod, nmap("8.8.8.8", "A"))
    warned = run(g, prod, nmap(request_id="B"))
    assert warned.response.decision.value == "WARNING" and warned.response.execution_allowed is False
    assert run(g, prod, nmap("8.8.8.8", "C")).response.decision.value == "DENY"


def test_sessions_are_separate_per_requester(prod):
    g = guard(max_requests=1)
    run(g, prod, nmap())
    assert g.apply(evaluate(nmap(), prod), "other").response.decision.value == "ALLOW"


def test_api_applies_session_rules_only_when_enabled(monkeypatch):
    from app.api import routes
    from app.core.config import get_settings
    from app.services import session_guard

    seen = []
    policy = load_policy(ROOT / "policy_v2" / "scope_rules.v2.json")
    monkeypatch.setattr(routes, "_evaluate", lambda data: evaluate(data, policy))
    monkeypatch.setattr(routes, "log_outcome", lambda outcome: seen.append(outcome) or outcome.response)
    data = nmap()
    session_guard.reset()
    for _ in range(3):
        assert routes._process(data).decision.value == "ALLOW"
    monkeypatch.setattr(get_settings(), "session_rules_enabled", True)
    monkeypatch.setattr(get_settings(), "session_max_requests", 1)
    try:
        assert routes._process(data).decision.value == "ALLOW"
        limited = routes._process(data)
        assert limited.decision.value == "DENY" and limited.authorization is None
        assert seen[-1].response.decision.value == "DENY"      # the log records the final decision
    finally:
        session_guard.reset()


# ---------------------------------------------------------------- evaluation

def test_evaluation_scenarios_have_no_false_allow():
    from evaluation.run_eval import run as evaluate_scenarios

    report = evaluate_scenarios(ROOT / "policy_v2" / "scope_rules.v2.json", 1)
    assert report["false_allow"] == 0
    assert report["weaker_than_expected"] == 0
    assert report["false_block"] == 0
    assert report["sessions_matched"] == "4/4"
