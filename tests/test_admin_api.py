"""Admin API /admin/v1: authentication, upload limits, contract, secrets never leak."""

import json
import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from tests.policy_store_helpers import (  # noqa: F401
    ADMIN_AUTH, ADMIN_SECRET, API_AUTH, API_SECRET, SIGN_SECRET, STD1, STD2, admin_call, custom, doc, dump, env,
    install, make_settings, raw, validate,
)

ROUTES = [
    ("GET", "/policies"), ("GET", "/policies/standard-2/2.1.0"), ("POST", "/policies"),
    ("POST", "/policies/validate"), ("POST", "/policies/standard-1/1.0.0/activate"),
    ("POST", "/policies/standard-1/1.0.0/archive"), ("POST", "/policies/standard-1/1.0.0/trash"),
    ("GET", "/active"), ("GET", "/audit"), ("GET", "/guidance"), ("POST", "/evaluate"),
]


# ---------- authentication ----------

@pytest.mark.parametrize("method,path", ROUTES)
def test_no_token_is_401(env, method, path):
    r = env.client.request(method, "/admin/v1" + path)
    assert r.status_code == 401 and r.json()["error"] == "unauthorized"


@pytest.mark.parametrize("method,path", ROUTES)
def test_validation_token_cannot_call_admin(env, method, path):
    r = env.client.request(method, "/admin/v1" + path, headers=API_AUTH)
    assert r.status_code == 401


def test_admin_token_cannot_call_validate(env):
    r = validate(env.client, headers=ADMIN_AUTH)
    assert r.status_code == 401 and r.json()["error"] == "unauthorized"
    assert validate(env.client, headers=API_AUTH).status_code == 200


@pytest.mark.parametrize("header", ["Bearer", "Bearer x y", "Basic abc", "bearer " + "x" * 600, ""])
def test_malformed_authorization_is_401(env, header):
    assert env.client.get("/admin/v1/active", headers={"Authorization": header}).status_code == 401


def test_source_ip_allow_list(env, monkeypatch):
    env.settings.admin_allowed_ips = ["192.168.140.1"]            # the test client is "testclient"
    r = admin_call(env.client, "GET", "/active")
    assert r.status_code == 403 and r.json()["error"] == "forbidden"
    env.settings.admin_allowed_ips = []                            # empty list = no IP restriction
    assert admin_call(env.client, "GET", "/active").status_code == 200


def test_admin_secret_must_differ_from_the_other_secrets(tmp_path):
    with pytest.raises(ValueError):
        make_settings(tmp_path, admin_api_secret=API_SECRET)
    with pytest.raises(ValueError):
        make_settings(tmp_path, admin_api_secret=SIGN_SECRET)
    with pytest.raises(ValueError):
        make_settings(tmp_path, admin_api_secret="short")
    with pytest.raises(ValueError):
        make_settings(tmp_path, admin_api_secret=None)             # store enabled needs it
    assert make_settings(tmp_path, admin_api_secret=None, policy_store_enabled=False)


def test_store_disabled_mounts_no_admin_routes(tmp_path):
    settings = make_settings(tmp_path, policy_store_enabled=False, admin_api_secret=None)
    client = TestClient(create_app(settings), raise_server_exceptions=False)
    assert client.get("/admin/v1/active", headers=ADMIN_AUTH).status_code == 404
    assert client.get("/health").json() == {"status": "ok"} or client.get("/health").status_code in (200, 503)


# ---------- upload ----------

def test_upload_is_201_and_not_active(env):
    r = admin_call(env.client, "POST", "/policies", raw_body=dump(custom("1.0.0")))
    body = r.json()
    assert r.status_code == 201 and body["state"] == "inactive" and len(body["sha256"]) == 64
    assert body["created_by"] == "laravel-admin" and body["coverage"]["rules_total"] > 0
    assert env.store.read_pointer()["profile_id"] == "standard-2"        # uploading never activates


def test_actor_header_is_recorded_and_sanitised(env):
    admin_call(env.client, "POST", "/policies", raw_body=dump(custom("1.0.0")), extra={"X-Admin-Actor": "user:7"})
    admin_call(env.client, "POST", "/policies", raw_body=dump(custom("1.0.1")), extra={"X-Admin-Actor": "bad actor!\n"})
    uploads = [e for e in env.store.audit_records() if e["action"] == "upload" and e["profile_id"] == "custom"]
    assert [u["actor"] for u in uploads] == ["user:7", "laravel-admin"]


def test_upload_over_the_size_limit_is_413(env):
    env.settings.admin_max_upload_bytes = 4096
    r = admin_call(env.client, "POST", "/policies", raw_body=b" " * 5000)
    assert r.status_code == 413 and r.json()["error"] == "payload_too_large"
    assert not any(v["profile_id"] == "custom" for v in env.store.list_versions())


@pytest.mark.parametrize("payload,reason", [
    (b"{oops", "invalid_json"),
    (b"[1]", "invalid_json"),
    (b'{"meta": {}, "meta": {}}', "duplicate_key"),
])
def test_bad_json_is_422_and_not_stored(env, payload, reason):
    r = admin_call(env.client, "POST", "/policies", raw_body=payload)
    assert r.status_code == 422 and r.json()["reason"] == reason
    assert [v["profile_id"] for v in env.store.list_versions()].count("custom") == 0


def test_unknown_field_and_risky_regex_are_422(env):
    d = custom(); d["tools"]["nmap"]["flags"]["-p"]["x"] = 1
    r = admin_call(env.client, "POST", "/policies", raw_body=dump(d))
    assert r.status_code == 422 and r.json()["reason"] == "schema"
    d = custom(); d["tools"]["ping"]["flags"]["-I"]["pattern"] = "^(a|aa)+$"
    r = admin_call(env.client, "POST", "/policies", raw_body=dump(d))
    assert r.status_code == 422 and r.json()["reason"] == "ceiling"
    assert r.json()["ceiling_violations"][0]["code"] == "PATTERN_NOT_ALLOWED"


def test_ceiling_violation_returns_clear_reasons_and_stores_nothing(env):
    d = custom(); d["engagement"]["allowed_targets"].append({"type": "ip", "value": "8.8.8.8"})
    r = admin_call(env.client, "POST", "/policies", raw_body=dump(d))
    body = r.json()
    assert r.status_code == 422 and body["reason"] == "ceiling"
    assert body["ceiling_violations"][0] == {"code": "TARGET_OUTSIDE", "path": "engagement.allowed_targets",
                                             "message": "target di luar ruang target ceiling"}
    assert env.store.list_versions(profile_id="custom") == []
    rejected = [e for e in env.store.audit_records() if e["action"] == "upload_rejected"]
    assert rejected and rejected[-1]["code"] == "ceiling" and rejected[-1]["sha256"]


def test_validate_reports_without_storing(env):
    d = custom("1.0.0")
    r = admin_call(env.client, "POST", "/policies/validate", raw_body=dump(d))
    body = r.json()
    assert r.status_code == 200 and body["ok"] is True and body["ceiling_violations"] == []
    assert body["coverage"]["rules_total"] > 0 and body["diff_vs_active"]["total_changes"] == 0
    assert env.store.list_versions(profile_id="custom") == []
    d["tools"]["nmap"]["flags"]["-p"]["port_list"] = {"max_ports": 100, "warning_max_ports": 1000}
    body = admin_call(env.client, "POST", "/policies/validate", raw_body=dump(d)).json()
    assert body["ok"] and any(c["path"].endswith(".-p") for c in body["diff_vs_active"]["changes"])
    d["engagement"]["allowed_targets"].append({"type": "ip", "value": "8.8.8.8"})
    body = admin_call(env.client, "POST", "/policies/validate", raw_body=dump(d)).json()
    assert body["ok"] is False and body["error"] == "ceiling"


# ---------- reads ----------

def test_list_get_active_audit_guidance(env):
    listing = admin_call(env.client, "GET", "/policies").json()["versions"]
    assert {(v["profile_id"], v["state"]) for v in listing} == {("standard-2", "active"), ("standard-1", "inactive")}
    assert all(v["sha256"] and v["created_at"] and v["created_by"] for v in listing)
    assert [v["version"] for v in admin_call(env.client, "GET", "/policies?profile_id=standard-1").json()["versions"]] == ["1.0.0"]
    one = admin_call(env.client, "GET", "/policies/standard-1/1.0.0").json()
    assert one["document"]["meta"]["profile_id"] == "standard-1" and one["ceiling_ok"] is True
    assert one["coverage"]["rules_total"] > 0
    assert admin_call(env.client, "GET", "/policies/standard-9/1.0.0").status_code == 404
    assert admin_call(env.client, "GET", "/policies/BAD ID/1.0.0").status_code in (400, 404)
    active = admin_call(env.client, "GET", "/active").json()
    assert active["pointer"]["profile_id"] == "standard-2" and active["runtime"]["state"] == "ok"
    page = admin_call(env.client, "GET", "/audit?limit=1").json()
    assert len(page["entries"]) == 1 and page["entries"][0]["action"] == "init_activate"
    guidance = admin_call(env.client, "GET", "/guidance").json()
    assert guidance["guidance_version"] and {"principles", "decisions", "fields", "ceiling"} <= set(guidance)
    assert any(f["field"] == "flags.<flag>.port_list" for f in guidance["fields"])


def test_activate_request_validation(env):
    cur = {"profile_id": "standard-2", "version": "2.1.0"}
    for body in ({}, {"reason": ""}, {"reason": "x"}, {"reason": "x" * 201, "expected_active": cur},
                 {"reason": "x", "expected_active": {"profile_id": "x"}}, {"reason": "x", "expected_active": cur, "z": 1},
                 {"reason": 5, "expected_active": cur}):
        assert admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate", body).status_code == 400, body
    assert admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate", raw_body=b"nope").status_code == 400
    assert admin_call(env.client, "POST", "/policies/standard-1/9.9.9/activate",
                      {"reason": "x", "expected_active": cur}).status_code == 404


# ---------- dry-run ----------

def test_dry_run_against_any_stored_version_issues_no_authorization(env):
    cmd = {"tool": "nmap", "action": "service_detection", "target": "10.99.99.1",
           "parameters": ["-sV", "-p", "1-500"]}
    for profile, version, decision in (("standard-2", "2.1.0", "ALLOW"), ("standard-1", "1.0.0", "WARNING")):
        r = admin_call(env.client, "POST", "/evaluate", {"profile_id": profile, "version": version, "command": cmd})
        body = r.json()
        assert r.status_code == 200 and body["dry_run"] is True and body["decision"] == decision
        assert "authorization" not in body and "execution_allowed" not in body
        assert body["profile_id"] == profile and len(body["policy_sha256"]) == 64
    assert env.store.read_pointer()["profile_id"] == "standard-2"       # a dry run never activates
    dry = [e for e in env.store.audit_records() if e["action"] == "dry_run"]
    assert [d["decision"] for d in dry] == ["ALLOW", "WARNING"] and all(d["sha256"] for d in dry)
    env.store.archive("standard-1", "1.0.0", "t")                       # archived versions can still be tried
    assert admin_call(env.client, "POST", "/evaluate", {"profile_id": "standard-1", "version": "1.0.0",
                                                        "command": cmd}).status_code == 200
    env.store.trash("standard-1", "1.0.0", "t")
    assert admin_call(env.client, "POST", "/evaluate", {"profile_id": "standard-1", "version": "1.0.0",
                                                        "command": cmd}).status_code == 404
    bad = admin_call(env.client, "POST", "/evaluate", {"profile_id": "standard-2", "version": "2.1.0",
                                                       "command": {"tool": 5}})
    assert bad.json()["decision"] == "DENY"


# ---------- secrets never leak ----------

def test_secrets_never_appear_in_responses_audit_or_logs(env, caplog):
    caplog.set_level(logging.DEBUG)
    texts = []
    for method, path, body, headers in [
        ("GET", "/active", None, ADMIN_AUTH), ("GET", "/audit?limit=200", None, ADMIN_AUTH),
        ("GET", "/policies", None, ADMIN_AUTH), ("GET", "/guidance", None, ADMIN_AUTH),
        ("POST", "/policies", dump(custom("1.0.0")), ADMIN_AUTH),
        ("GET", "/active", None, {"Authorization": f"Bearer {API_SECRET}"}),
        ("GET", "/active", None, {"Authorization": "Bearer wrong"}),
    ]:
        r = env.client.request(method, "/admin/v1" + path, content=body, headers=headers)
        texts.append(r.text + json.dumps(dict(r.headers)))
    validate(env.client)
    env.store.pointer_path.write_text("garbage")                      # provoke a logged failure
    env.runtime._sig = None
    env.runtime.current()
    texts.append(env.store.audit_path.read_text())
    texts.append(env.settings.history_log_path.read_text())
    texts.append(caplog.text)
    blob = "\n".join(texts)
    for secret in (ADMIN_SECRET, API_SECRET, SIGN_SECRET):
        assert secret not in blob
    assert "Bearer" not in env.store.audit_path.read_text()
