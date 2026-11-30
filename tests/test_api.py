import asyncio
import json
from types import SimpleNamespace

import pytest
from app.core.policy import get_policy
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes
from app.core.config import get_settings
from app.core.security import (
    MAX_BODY_BYTES,
    BodyTooLarge,
    extract_bearer_token,
    is_authenticated,
    read_limited_body,
    verify_token,
)
from app.services import history_logger

SECRET = get_settings().api_secret.get_secret_value()
AUTH = {"Authorization": f"Bearer {SECRET}"}
URL = "/api/v1/validate"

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
    app = FastAPI()
    app.include_router(routes.router)
    return TestClient(app, raise_server_exceptions=False)


def post(client, body, headers=AUTH):
    data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
    return client.post(URL, content=data, headers=headers)


def records(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------- /health ----------

def test_health_ok_without_token(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert SECRET not in response.text


def test_health_unavailable_when_policy_fails(client, monkeypatch):
    def boom():
        raise RuntimeError("policy-rusak-rahasia")
    monkeypatch.setattr(routes, "get_policy", boom)
    response = client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}
    assert "rahasia" not in response.text


# ---------- autentikasi ----------

@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer wrong-token"},
    {"Authorization": SECRET},
    {"Authorization": f"Basic {SECRET}"},
    {"Authorization": "Bearer"},
    {"Authorization": f"Bearer {SECRET} extra"},
    {"Authorization": f"Bearer  {SECRET}"},
    {"Authorization": "Bearer "},
], ids=["tanpa-header", "token-salah", "tanpa-skema", "skema-basic", "bearer-saja",
        "bagian-tambahan", "spasi-ganda", "token-kosong"])
def test_unauthorized_requests(client, log_path, headers):
    response = post(client, BASE, headers)
    assert response.status_code == 401
    assert response.json()["error"] == "unauthorized"
    assert response.headers["www-authenticate"] == "Bearer"
    assert SECRET not in response.text
    assert records(log_path) == []


def test_missing_and_wrong_token_look_identical(client):
    missing = post(client, BASE, {})
    wrong = post(client, BASE, {"Authorization": "Bearer wrong"})
    assert missing.status_code == wrong.status_code == 401
    assert missing.json() == wrong.json()


def test_scheme_is_case_insensitive(client):
    response = post(client, BASE, {"Authorization": f"bearer {SECRET}"})
    assert response.status_code == 200


def test_auth_checked_before_body(client, log_path):
    response = post(client, b"x" * (MAX_BODY_BYTES + 1), {})
    assert response.status_code == 401
    assert records(log_path) == []


# ---------- keputusan ----------

def test_allow_request(client, log_path):
    response = post(client, BASE)
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "ALLOW"
    assert body["risk_level"] == "LOW"
    assert body["execution_allowed"] is True
    assert body["request_id"] == "REQ-001"
    assert body["reasons"] == []
    assert body["policy_version"] == get_policy().policy_version
    assert response.headers["cache-control"] == "no-store"
    assert len(records(log_path)) == 1


def test_warning_request(client, log_path):
    response = post(client, {**BASE, "parameters": ["-sV", "-T", "4"]})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "WARNING"
    assert body["execution_allowed"] is False
    assert records(log_path)[0]["decision"] == "WARNING"


def test_deny_request(client, log_path):
    response = post(client, {**BASE, "parameters": ["-sV", "-iR"]})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "DENY"
    assert body["execution_allowed"] is False
    assert records(log_path)[0]["decision"] == "DENY"


def test_invalid_structure_denied_and_logged(client, log_path):
    response = post(client, {**BASE, "parameters": "nmap -sV 192.168.100.50"})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "DENY"
    assert body["request_id"] == "REQ-001"
    rec = records(log_path)
    assert len(rec) == 1
    assert rec[0]["tool"] is None and rec[0]["parameters"] is None


def test_extra_field_denied(client):
    body = post(client, {**BASE, "extra_field": "x"}).json()
    assert body["decision"] == "DENY"
    assert body["execution_allowed"] is False


def test_malformed_json_denied_and_logged(client, log_path):
    response = post(client, b"{bukan json")
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "DENY"
    assert body["request_id"] == "UNKNOWN"
    assert body["execution_allowed"] is False
    assert len(records(log_path)) == 1


@pytest.mark.parametrize("raw", [
    b"", b"[]", b"null", b'"nmap -sV"', b"123", b"\xff\xfe\x00bad",
], ids=["kosong", "list", "null", "string", "angka", "bytes-rusak"])
def test_non_object_bodies_denied(client, log_path, raw):
    response = post(client, raw)
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "DENY"
    assert body["execution_allowed"] is False
    assert len(records(log_path)) == 1


def test_deeply_nested_json_denied(client):
    response = post(client, b"[" * 10000)
    assert response.status_code == 200
    assert response.json()["decision"] == "DENY"


VARIANTS = [
    {},
    {"target": "10.0.0.1"},
    {"tool": "hydra"},
    {"parameters": ["-iR"]},
    {"parameters": ["-sV", "-T", "4"]},
    {"parameters": ["-sV", "-p", "1-50"]},
    {"parameters": ["-sV", "-p", "1-500"]},
    {"parameters": "x"},
    {"action": "port_scan"},
    {"target": "192.168.100.0/24"},
    {"parameters": []},
    {"parameters": ["-sV", "-sV"]},
    {"requested_by": ""},
    {"tool": "whois", "action": "domain_lookup", "target": "example.com", "parameters": []},
]


@pytest.mark.parametrize("variant", VARIANTS)
def test_api_never_allows_execution_unless_allow(client, log_path, variant):
    response = post(client, {**BASE, **variant})
    assert response.status_code == 200
    body = response.json()
    assert body["execution_allowed"] == (body["decision"] == "ALLOW")
    if variant:
        assert body["decision"] != "ALLOW"
        assert body["execution_allowed"] is False
    assert len(records(log_path)) == 1


def test_response_has_expected_fields(client):
    body = post(client, BASE).json()
    assert set(body) == {
        "request_id", "decision", "risk_level", "execution_allowed",
        "reasons", "validation", "policy_version", "authorization",
        "reason_details", "checks", "profile_id", "policy_sha256",
    }
    assert set(body["validation"]) == {
        "command_valid", "target_valid", "tool_valid", "parameters_valid",
    }


# ---------- batas ukuran ----------

def test_oversized_body_rejected(client, log_path):
    response = post(client, b"x" * (MAX_BODY_BYTES + 1))
    assert response.status_code == 413
    assert response.json()["error"] == "payload_too_large"
    assert records(log_path) == []


def test_body_at_limit_is_read(client):
    response = post(client, b" " * MAX_BODY_BYTES)
    assert response.status_code == 200
    assert response.json()["decision"] == "DENY"


class FakeRequest:
    def __init__(self, chunks, headers=None):
        self.headers = headers or {}
        self._chunks = chunks

    async def stream(self):
        for chunk in self._chunks:
            yield chunk


def test_read_limited_body_joins_chunks():
    body = asyncio.run(read_limited_body(FakeRequest([b"ab", b"cd"]), limit=10))
    assert body == b"abcd"


def test_read_limited_body_rejects_stream_over_limit():
    request = FakeRequest([b"a" * 10, b"b" * 10])
    with pytest.raises(BodyTooLarge):
        asyncio.run(read_limited_body(request, limit=15))


def test_read_limited_body_rejects_declared_length():
    request = FakeRequest([b"x"], {"content-length": "99999"})
    with pytest.raises(BodyTooLarge):
        asyncio.run(read_limited_body(request, limit=100))


def test_read_limited_body_rejects_invalid_content_length():
    request = FakeRequest([b"x"], {"content-length": "abc"})
    with pytest.raises(BodyTooLarge):
        asyncio.run(read_limited_body(request, limit=100))


# ---------- fail-closed ----------

def test_log_failure_denies_via_api(client, tmp_path, monkeypatch):
    broken = tmp_path / "tidak-ada" / "history.jsonl"
    monkeypatch.setattr(
        history_logger, "get_settings", lambda: SimpleNamespace(history_log_path=broken)
    )
    response = post(client, BASE)
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "DENY"
    assert body["risk_level"] == "HIGH"
    assert body["execution_allowed"] is False
    assert any("history:" in reason for reason in body["reasons"])


def test_internal_error_returns_generic_500(client, log_path, monkeypatch):
    def boom(data):
        raise RuntimeError("detail-rahasia")
    monkeypatch.setattr(routes, "evaluate", boom)
    response = post(client, BASE)
    assert response.status_code == 500
    assert response.json()["error"] == "internal_error"
    assert "rahasia" not in response.text
    assert "decision" not in response.json()
    assert records(log_path) == []


def test_get_on_validate_not_allowed(client):
    assert client.get(URL, headers=AUTH).status_code == 405


# ---------- security: unit ----------

def test_extract_bearer_token_valid():
    assert extract_bearer_token("Bearer abc") == "abc"
    assert extract_bearer_token("bearer abc") == "abc"
    assert extract_bearer_token("BEARER abc") == "abc"


@pytest.mark.parametrize("header", [
    None, "", "Bearer", "Bearer ", "Basic abc", "abc", "Bearer a b", "Bearer  a",
    123, "Bearer " + "x" * 513,
])
def test_extract_bearer_token_invalid(header):
    assert extract_bearer_token(header) is None


def test_verify_token():
    assert verify_token("rahasia", "rahasia") is True
    assert verify_token("rahasia", "rahasiA") is False
    assert verify_token("rahasia", "") is False
    assert verify_token("", "") is False
    assert verify_token(None, "rahasia") is False
    assert verify_token("rahasia", None) is False
    assert verify_token("\ud800", "rahasia") is False  # surrogate: gagal di-encode


def test_is_authenticated_with_real_secret():
    assert is_authenticated(f"Bearer {SECRET}") is True
    assert is_authenticated("Bearer salah") is False
    assert is_authenticated(None) is False


def test_is_authenticated_fails_closed_when_settings_break(monkeypatch):
    def boom():
        raise RuntimeError("settings rusak")
    monkeypatch.setattr("app.core.security.get_settings", boom)
    assert is_authenticated(f"Bearer {SECRET}") is False


# ---------- signed authorization (Tahap 14) ----------

def test_allow_response_carries_valid_authorization(client):
    from app.core.signing import verify_authorization
    body = post(client, BASE).json()
    auth = body["authorization"]
    assert body["decision"] == "ALLOW"
    assert set(auth) == {"issued_at", "expires_at", "algorithm", "signature"}
    assert verify_authorization(
        auth, "REQ-001", "nmap", "service_detection", "192.168.100.50", ["-sV"], get_policy().policy_version
    )


@pytest.mark.parametrize("override", [
    {"parameters": ["-sV", "-T", "4"]},
    {"parameters": ["-sV", "-iR"]},
    {"target": "10.0.0.1"},
    {"parameters": "x"},
], ids=["warning", "deny-param", "deny-target", "deny-struktur"])
def test_non_allow_has_no_authorization(client, override):
    body = post(client, {**BASE, **override}).json()
    assert body["decision"] != "ALLOW"
    assert body["authorization"] is None


def test_signing_failure_denies(client, monkeypatch):
    def boom(**kwargs):
        raise routes.SigningError("rusak")
    monkeypatch.setattr(routes, "create_authorization", boom)
    body = post(client, BASE).json()
    assert body["decision"] == "DENY"
    assert body["risk_level"] == "HIGH"
    assert body["execution_allowed"] is False
    assert body["authorization"] is None
    assert any("signing:" in r for r in body["reasons"])
