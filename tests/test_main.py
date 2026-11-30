import json
from types import SimpleNamespace

import pytest
from app.core.policy import get_policy
from fastapi.testclient import TestClient

from app import main
from app.core.config import get_settings
from app.core.signing import verify_authorization
from app.main import create_app
from app.services import history_logger

SECRET = get_settings().api_secret.get_secret_value()
AUTH = {"Authorization": f"Bearer {SECRET}"}

BASE = {
    "request_id": "REQ-001",
    "tool": "nmap",
    "action": "service_detection",
    "target": "192.168.100.50",
    "parameters": ["-sV"],
    "requested_by": "laravel-app",
}


@pytest.fixture
def log_path(tmp_path, monkeypatch):
    path = tmp_path / "history.jsonl"
    monkeypatch.setattr(
        history_logger, "get_settings", lambda: SimpleNamespace(history_log_path=path)
    )
    return path


@pytest.fixture
def client(log_path):
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c


def post(client, body, headers=AUTH):
    return client.post("/api/v1/validate", content=json.dumps(body).encode(), headers=headers)


# ---------- dasar ----------

def test_health_ok(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_app_metadata():
    app = create_app()
    assert app.title == get_settings().app_name
    assert app.version == main.APP_VERSION


# ---------- dokumentasi ----------

def test_docs_disabled_in_production(log_path):
    prod = SimpleNamespace(app_name="Scope Enforcer", app_env="production")
    with TestClient(create_app(prod), raise_server_exceptions=False) as c:
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404
        assert c.get("/health").status_code == 200


def test_docs_enabled_in_development(log_path):
    dev = SimpleNamespace(app_name="Scope Enforcer", app_env="development")
    with TestClient(create_app(dev), raise_server_exceptions=False) as c:
        assert c.get("/openapi.json").status_code == 200


# ---------- CORS ----------

def test_no_cors_headers(client):
    response = client.get("/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in response.headers
    preflight = client.options(
        "/api/v1/validate",
        headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in preflight.headers


# ---------- format error konsisten ----------

def test_not_found_is_consistent(client):
    response = client.get("/tidak-ada")
    assert response.status_code == 404
    assert response.json() == {
        "error": "not_found", "detail": "Resource tidak ditemukan.", "request_id": None,
    }
    assert response.headers["cache-control"] == "no-store"


def test_method_not_allowed_is_consistent(client):
    response = client.get("/api/v1/validate", headers=AUTH)
    assert response.status_code == 405
    assert response.json()["error"] == "method_not_allowed"


def test_unhandled_exception_is_generic_500(log_path):
    app = create_app()

    async def boom():
        raise RuntimeError("detail-rahasia")

    app.add_api_route("/boom", boom)
    with TestClient(app, raise_server_exceptions=False) as c:
        response = c.get("/boom")
    assert response.status_code == 500
    assert response.json()["error"] == "internal_error"
    assert "rahasia" not in response.text


# ---------- fail-closed saat start ----------

def test_startup_fails_when_policy_invalid(monkeypatch):
    def boom():
        raise RuntimeError("kebijakan rusak")
    monkeypatch.setattr(main, "get_policy", boom)
    with pytest.raises(Exception):
        with TestClient(create_app()):
            pass


def test_startup_fails_when_settings_invalid(monkeypatch):
    def boom():
        raise RuntimeError("settings rusak")
    app = create_app()
    monkeypatch.setattr(main, "get_settings", boom)
    with pytest.raises(Exception):
        with TestClient(app):
            pass


# ---------- alur lengkap lewat aplikasi utuh ----------

def test_validate_requires_token(client):
    response = post(client, BASE, {})
    assert response.status_code == 401
    assert response.json()["error"] == "unauthorized"


def test_full_flow_allow_with_valid_authorization(client, log_path):
    body = post(client, BASE).json()
    assert body["decision"] == "ALLOW"
    assert body["execution_allowed"] is True
    assert verify_authorization(
        body["authorization"], "REQ-001", "nmap", "service_detection",
        "192.168.100.50", ["-sV"], get_policy().policy_version,
    )
    assert len(log_path.read_text().splitlines()) == 1


def test_full_flow_deny_has_no_authorization(client):
    body = post(client, {**BASE, "parameters": ["-sV", "-iR"]}).json()
    assert body["decision"] == "DENY"
    assert body["execution_allowed"] is False
    assert body["authorization"] is None
