import json
import os
import re
import threading
from types import SimpleNamespace

import pytest

from app.core.config import get_settings
from app.core.policy import get_policy
from app.schemas.command_schema import CommandRequest
from app.schemas.response_schema import Decision, RiskLevel
from app.services import history_logger
from app.services.command_parser import ParsedCommand
from app.services.decision_engine import DecisionOutcome, evaluate
from app.services.history_logger import (
    LOG_FAILURE_REASON,
    MAX_FIELD_LENGTH,
    MAX_PARAMETERS_LOGGED,
    append_record,
    build_record,
    log_outcome,
)

ALLOW, WARNING, DENY = Decision.ALLOW, Decision.WARNING, Decision.DENY

BASE = {
    "request_id": "REQ-001",
    "tool": "nmap",
    "action": "service_detection",
    "target": "192.168.100.50",
    "parameters": ["-sV"],
    "requested_by": "laravel-app",
}

EXPECTED_KEYS = {
    "timestamp", "request_id", "requested_by", "tool", "action", "target",
    "parameters", "risk_level", "decision", "execution_allowed", "validation",
    "reasons", "risk_factors", "reason_codes", "policy_version", "profile_id", "policy_sha256",
}


def outcome(**override):
    return evaluate({**BASE, **override})


def read_records(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------- pencatatan berhasil ----------

def test_allow_is_logged_with_required_fields(tmp_path):
    log = tmp_path / "history.jsonl"
    result = log_outcome(outcome(), log)
    assert result.decision == ALLOW
    records = read_records(log)
    assert len(records) == 1
    rec = records[0]
    assert rec["request_id"] == "REQ-001"
    assert rec["requested_by"] == "laravel-app"
    assert rec["tool"] == "nmap"
    assert rec["action"] == "service_detection"
    assert rec["target"] == "192.168.100.50"
    assert rec["parameters"] == ["-sV"]
    assert rec["risk_level"] == "LOW"
    assert rec["decision"] == "ALLOW"
    assert rec["execution_allowed"] is True
    assert rec["reasons"] == []
    assert rec["policy_version"] == get_policy().policy_version


def test_timestamp_is_utc_iso_format(tmp_path):
    log = tmp_path / "history.jsonl"
    log_outcome(outcome(), log)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", read_records(log)[0]["timestamp"])


def test_record_has_only_whitelisted_keys(tmp_path):
    log = tmp_path / "history.jsonl"
    log_outcome(outcome(), log)
    assert set(read_records(log)[0]) == EXPECTED_KEYS


def test_appends_and_preserves_existing_content(tmp_path):
    log = tmp_path / "history.jsonl"
    log.write_text('{"old":1}\n', encoding="utf-8")
    log_outcome(outcome(), log)
    log_outcome(outcome(parameters=["-sV", "-iR"]), log)
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert lines[0] == '{"old":1}'
    assert json.loads(lines[1])["decision"] == "ALLOW"
    assert json.loads(lines[2])["decision"] == "DENY"


def test_warning_is_logged_without_execution(tmp_path):
    log = tmp_path / "history.jsonl"
    result = log_outcome(outcome(parameters=["-sV", "-T", "4"]), log)
    assert result.decision == WARNING
    rec = read_records(log)[0]
    assert rec["decision"] == "WARNING"
    assert rec["risk_level"] == "MEDIUM"
    assert rec["execution_allowed"] is False


def test_deny_is_logged_with_reasons(tmp_path):
    log = tmp_path / "history.jsonl"
    result = log_outcome(outcome(parameters=["-sV", "-iR"]), log)
    assert result.decision == DENY
    rec = read_records(log)[0]
    assert rec["decision"] == "DENY"
    assert rec["execution_allowed"] is False
    assert rec["reasons"]
    assert rec["validation"]["parameters_valid"] is False


def test_invalid_structure_logs_no_raw_input(tmp_path):
    log = tmp_path / "history.jsonl"
    log_outcome(outcome(parameters="secretmark"), log)
    rec = read_records(log)[0]
    assert rec["decision"] == "DENY"
    assert rec["tool"] is None
    assert rec["target"] is None
    assert rec["parameters"] is None
    assert "secretmark" not in log.read_text(encoding="utf-8").lower()


def test_unsafe_request_id_logged_as_unknown(tmp_path):
    log = tmp_path / "history.jsonl"
    log_outcome(evaluate({**BASE, "request_id": "x; rm -rf /", "parameters": "bad"}), log)
    assert read_records(log)[0]["request_id"] == "UNKNOWN"


def test_success_returns_original_response(tmp_path):
    original = outcome()
    assert log_outcome(original, tmp_path / "history.jsonl") is original.response


def test_risk_factors_are_recorded(tmp_path):
    log = tmp_path / "history.jsonl"
    log_outcome(outcome(parameters=["-sV", "-iR"]), log)
    factors = read_records(log)[0]["risk_factors"]
    assert {"rule_id": "RISK-PARAM", "level": "HIGH"} in factors


def test_reason_codes_are_recorded_as_codes_only(tmp_path):
    log = tmp_path / "history.jsonl"
    log_outcome(outcome(parameters=["-sV", "-iR"]), log)
    log_outcome(outcome(), log)
    deny, allow = read_records(log)
    assert "PARAM_OPTION_UNKNOWN" in deny["reason_codes"] or "PARAM_OPTION_FORBIDDEN" in deny["reason_codes"]
    assert "RISK_HIGH" in deny["reason_codes"]
    assert all(c == c.upper() and " " not in c for c in deny["reason_codes"])
    assert allow["reason_codes"] == []


# ---------- fail-closed ----------

@pytest.mark.parametrize("override", [{}, {"parameters": ["-sV", "-T", "4"]}], ids=["allow", "warning"])
def test_log_failure_revokes_permission(tmp_path, override):
    original = outcome(**override)
    assert original.response.decision != DENY
    result = log_outcome(original, tmp_path / "missing" / "history.jsonl")
    assert result.decision == DENY
    assert result.risk_level == RiskLevel.HIGH
    assert result.execution_allowed is False
    assert LOG_FAILURE_REASON in result.reasons
    assert all(reason in result.reasons for reason in original.response.reasons)
    assert result.request_id == original.response.request_id
    assert result.policy_version == original.response.policy_version


def test_log_path_is_directory_denied(tmp_path):
    result = log_outcome(outcome(), tmp_path)
    assert result.decision == DENY
    assert result.execution_allowed is False


def test_symlink_log_path_refused(tmp_path):
    real = tmp_path / "real.jsonl"
    link = tmp_path / "link.jsonl"
    link.symlink_to(real)
    result = log_outcome(outcome(), link)
    assert result.decision == DENY
    assert result.execution_allowed is False
    assert not real.exists()


@pytest.mark.parametrize("garbage", [None, {}, "x", 123], ids=["none", "dict", "string", "angka"])
def test_garbage_outcome_denied_and_nothing_written(tmp_path, garbage):
    log = tmp_path / "history.jsonl"
    result = log_outcome(garbage, log)
    assert result.decision == DENY
    assert result.risk_level == RiskLevel.HIGH
    assert result.execution_allowed is False
    assert result.request_id == "UNKNOWN"
    assert not log.exists()


def test_settings_unavailable_denied(monkeypatch):
    def boom():
        raise RuntimeError("settings rusak")
    monkeypatch.setattr(history_logger, "get_settings", boom)
    result = log_outcome(outcome())
    assert result.decision == DENY
    assert result.execution_allowed is False
    assert result.request_id == "REQ-001"


def test_default_path_comes_from_settings(tmp_path, monkeypatch):
    log = tmp_path / "from-settings.jsonl"
    monkeypatch.setattr(history_logger, "get_settings", lambda: SimpleNamespace(history_log_path=log))
    assert log_outcome(outcome()).decision == ALLOW
    assert len(read_records(log)) == 1


# ---------- keamanan isi dan file ----------

def test_no_secret_in_log(tmp_path):
    log = tmp_path / "history.jsonl"
    log_outcome(outcome(), log)
    log_outcome(outcome(parameters=["-sV", "-iR"]), log)
    text = log.read_text(encoding="utf-8")
    assert get_settings().api_secret.get_secret_value() not in text
    assert "api_secret" not in text.lower()
    assert "bearer" not in text.lower()


def test_newlines_are_escaped_single_line(tmp_path):
    log = tmp_path / "history.jsonl"
    append_record({"note": "a\nb\r\nc", "x": "\u00e9"}, log)
    raw = log.read_bytes()
    assert raw.count(b"\n") == 1
    assert raw.endswith(b"\n")
    assert json.loads(raw)["note"] == "a\nb\r\nc"


def test_long_fields_are_truncated():
    request = CommandRequest.model_construct(
        request_id="REQ-001", tool="nmap", action="service_detection",
        target="A" * 10000, parameters=["B" * 10000] * 100, requested_by="laravel-app",
    )
    base = outcome()
    crafted = DecisionOutcome(base.response, ParsedCommand(request, "ip", "x"), base.risk)
    rec = build_record(crafted)
    assert len(rec["target"]) <= MAX_FIELD_LENGTH
    assert len(rec["parameters"]) <= MAX_PARAMETERS_LOGGED
    assert all(len(p) <= MAX_FIELD_LENGTH for p in rec["parameters"])


def test_concurrent_appends_do_not_interleave(tmp_path):
    log = tmp_path / "history.jsonl"
    original = outcome()
    failures = []

    def worker():
        for _ in range(10):
            if log_outcome(original, log).decision != ALLOW:
                failures.append(1)

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not failures
    assert len(read_records(log)) == 100


def test_new_file_not_accessible_by_others(tmp_path):
    log = tmp_path / "history.jsonl"
    log_outcome(outcome(), log)
    assert os.stat(log).st_mode & 0o007 == 0
