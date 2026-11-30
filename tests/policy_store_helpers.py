"""Shared helpers for the policy store tests (dummy secrets only)."""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import admin, routes
from app.core import policy_runtime, signing
from app.core import security
from app.core.config import Settings
from app.core.policy_store import PolicyStore
from app.services import history_logger

ROOT = Path(__file__).resolve().parent.parent
PROFILES = ROOT / "policy_v2" / "profiles"
CEILING = ROOT / "policy_v2" / "ceiling.json"
STD1, STD2 = PROFILES / "standard-1.json", PROFILES / "standard-2.json"

API_SECRET = "a" * 40
SIGN_SECRET = "s" * 40
ADMIN_SECRET = "m" * 40
API_AUTH = {"Authorization": f"Bearer {API_SECRET}"}
ADMIN_AUTH = {"Authorization": f"Bearer {ADMIN_SECRET}"}

_cache: dict[str, bytes] = {}


def raw(path: Path) -> bytes:
    if str(path) not in _cache:
        _cache[str(path)] = path.read_bytes()
    return _cache[str(path)]


def doc(path: Path = STD2) -> dict:
    return json.loads(raw(path))


def dump(data: dict) -> bytes:
    return json.dumps(data).encode("utf-8")


def custom(version: str = "1.0.0", base: Path = STD2, mutate=None) -> dict:
    """A Custom profile derived from a standard profile (valid unless `mutate` breaks it)."""
    data = copy.deepcopy(doc(base))
    data["meta"].update({"profile_id": "custom", "policy_version": version, "parent_version": "standard-2:2.1.0",
                         "description": "profil uji", "created_by": "test"})
    if mutate:
        mutate(data)
    return data


def make_settings(tmp_path: Path, **override) -> Settings:
    values = dict(_env_file=None, api_secret=API_SECRET, signing_secret=SIGN_SECRET,
                  admin_api_secret=ADMIN_SECRET, policy_store_enabled=True,
                  policy_data_dir=tmp_path / "data", ceiling_path=CEILING,
                  admin_allowed_ips=["testclient"], history_log_path=tmp_path / "history.jsonl")
    values.update(override)
    return Settings(**values)


def install(monkeypatch, settings: Settings) -> None:
    for module in (routes, admin, policy_runtime, security, signing, history_logger):
        monkeypatch.setattr(module, "get_settings", lambda s=settings: s)
    for fn in (policy_runtime.get_store, policy_runtime.get_runtime, policy_runtime.legacy_sha256):
        fn.cache_clear()


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Store enabled, Standard 1 and 2 imported, Standard 2 active, HTTP client for both APIs."""
    settings = make_settings(tmp_path)
    install(monkeypatch, settings)
    store = policy_runtime.get_store()
    store.import_initial([STD2, STD1], "standard-2", actor="test-init")
    app = FastAPI()
    app.include_router(routes.router)
    app.include_router(admin.router)
    client = TestClient(app, raise_server_exceptions=False)
    yield SimpleNamespace(client=client, store=store, runtime=policy_runtime.get_runtime(), settings=settings,
                          tmp=tmp_path, app=app)
    for fn in (policy_runtime.get_store, policy_runtime.get_runtime, policy_runtime.legacy_sha256):
        fn.cache_clear()


def validate(client, tool="nmap", action="service_detection", target="10.99.99.1",
             params=("-sV", "-p", "80"), rid="REQ-1", headers=API_AUTH):
    body = {"request_id": rid, "tool": tool, "action": action, "target": target,
            "parameters": list(params), "requested_by": "laravel-app"}
    return client.post("/api/v1/validate", content=json.dumps(body).encode(), headers=headers)


def admin_call(client, method, path, body=None, raw_body=None, headers=ADMIN_AUTH, extra=None):
    h = {**headers, **(extra or {})}
    content = raw_body if raw_body is not None else (None if body is None else json.dumps(body).encode())
    return client.request(method, "/admin/v1" + path, content=content, headers=h)
