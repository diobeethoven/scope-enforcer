import pytest
from pydantic import ValidationError

from app.core.config import BASE_DIR, Settings, get_settings

API = "a" * 40
SIGN = "b" * 40

ENV_NAMES = (
    "APP_NAME", "APP_ENV", "API_SECRET", "SIGNING_SECRET", "AUTH_TTL_SECONDS",
    "SCOPE_RULES_PATH", "HISTORY_LOG_PATH", "HOST", "PORT",
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)


def make(**kw):
    args = {"_env_file": None, "api_secret": API, "signing_secret": SIGN}
    args.update(kw)
    return Settings(**args)


# ---------- default aman ----------

def test_safe_defaults():
    s = make()
    assert s.app_env == "production"
    assert s.host == "127.0.0.1"
    assert s.port == 8000
    assert s.auth_ttl_seconds == 60


# ---------- secret wajib dan kuat ----------

def test_api_secret_required():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, signing_secret=SIGN)


def test_signing_secret_required():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_secret=API)


@pytest.mark.parametrize("value", ["", "pendek", "a" * 31, "replace-with-" + "x" * 40])
def test_weak_api_secret_rejected(value):
    with pytest.raises(ValidationError):
        make(api_secret=value)


@pytest.mark.parametrize("value", ["", "pendek", "b" * 31, "replace-with-" + "x" * 40])
def test_weak_signing_secret_rejected(value):
    with pytest.raises(ValidationError):
        make(signing_secret=value)


def test_minimum_length_accepted():
    assert make(api_secret="a" * 32, signing_secret="b" * 32)


def test_secrets_not_exposed_in_repr():
    s = make()
    text = repr(s) + str(s)
    assert API not in text
    assert SIGN not in text


# ---------- path ----------

def test_default_paths_are_absolute_under_project():
    s = make()
    assert s.scope_rules_path == (BASE_DIR / "policy_v2/scope_rules.v2.json").resolve()
    assert s.history_log_path == (BASE_DIR / "app/storage/history_log.jsonl").resolve()


def test_relative_path_resolved_from_project_root_not_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    s = make(scope_rules_path="custom/rules.json")
    assert s.scope_rules_path == (BASE_DIR / "custom/rules.json").resolve()


def test_absolute_path_is_kept(tmp_path):
    target = tmp_path / "rules.json"
    assert make(scope_rules_path=str(target)).scope_rules_path == target.resolve()


# ---------- lain-lain ----------

def test_get_settings_is_cached():
    assert get_settings() is get_settings()


def test_unknown_options_are_ignored():
    assert make(unknown_option="x").app_name == "Scope Enforcer"


# ---------- kebersihan repositori ----------

def test_env_example_contains_only_placeholders():
    lines = (BASE_DIR / ".env.example").read_text(encoding="utf-8").splitlines()
    values = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
    assert values["API_SECRET"].startswith("replace-with")
    assert values["SIGNING_SECRET"].startswith("replace-with")


def test_gitignore_covers_secrets_and_runtime_log():
    entries = (BASE_DIR / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".env" in entries
    assert "app/storage/history_log.jsonl" in entries


@pytest.mark.skipif(not (BASE_DIR / ".env").exists(), reason=".env tidak ada")
def test_env_file_not_accessible_by_group_or_others():
    assert (BASE_DIR / ".env").stat().st_mode & 0o077 == 0
