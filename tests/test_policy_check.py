"""Tests for the offline policy checker (python -m app.core.policy_check)."""

import json
import subprocess
import sys
from pathlib import Path

from app.core import policy_check
from tests.conftest import V2_FILE

ROOT = Path(__file__).resolve().parent.parent


def test_valid_file_is_ok(capsys):
    assert policy_check.main([str(V2_FILE)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("OK policy_version=")


def test_invalid_file_exit_1_and_short_message(tmp_path, capsys):
    data = json.loads(V2_FILE.read_text(encoding="utf-8"))
    data["runtime"]["default_policy"] = "ALLOW"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(data), encoding="utf-8")
    assert policy_check.main([str(bad)]) == 1
    out = capsys.readouterr().out
    assert "OK" not in out.split()[:1]
    assert len(out.splitlines()) <= policy_check.MAX_LINES + 1


def test_missing_and_garbage_files_exit_1(tmp_path):
    assert policy_check.main([str(tmp_path / "nope.json")]) == 1
    junk = tmp_path / "junk.json"
    junk.write_text("{ not json", encoding="utf-8")
    assert policy_check.main([str(junk)]) == 1


def test_usage_error_exit_2(capsys):
    assert policy_check.main([]) == 2
    assert policy_check.main(["a", "b"]) == 2


def test_module_runs_without_env_or_secrets(tmp_path):
    """Runs from an empty directory with no .env and no secrets in the environment."""
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run(
        [sys.executable, "-m", "app.core.policy_check", str(V2_FILE)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("OK")


def test_checker_does_not_load_settings_or_service():
    source = (ROOT / "app" / "core" / "policy_check.py").read_text(encoding="utf-8")
    assert "get_settings" not in source and "get_policy" not in source
    assert "app.main" not in source
