"""Phase 4: human approval of WARNING decisions (dummy secrets only, no network)."""

import json
import random
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api import admin, approval, routes
from app.core import approval_store, policy_runtime, security, signing
from app.core.config import Settings
from app.core.signing import (
    AuthorizationToken, canonical_string_v3, create_approval_authorization, create_authorization,
    verify_approval_authorization, verify_authorization,
)
from tests.policy_store_helpers import (
    ADMIN_AUTH, API_AUTH, API_SECRET, CEILING, SIGN_SECRET, STD1, STD2, admin_call, install, make_settings, validate,
)
from app.api import routes as _routes  # noqa: F401
from app.services import history_logger

APPROVAL_SECRET = "p" * 40
APPROVAL_AUTH = {"Authorization": f"Bearer {APPROVAL_SECRET}"}
WARN = ("-sV", "-p", "1-2000")                  # Standard 2: WARNING (needs review)
T4 = ("-sV", "-T", "4")                         # WARNING in Standard 1 and Standard 2
A_FLAG = ("-sV", "-A")                          # Standard 2 WARNING, Standard 1 DENY
ALLOW = ("-sV", "-p", "80")
DENY = ("-sV", "-p", "1-6000")


def build(tmp_path, monkeypatch, enabled=True, **override):
    settings = make_settings(tmp_path, approval_enabled=enabled,
                             approval_api_secret=APPROVAL_SECRET if enabled else None,
                             approval_data_dir=tmp_path / "approvals", **override)
    install(monkeypatch, settings)
    monkeypatch.setattr(approval, "get_settings", lambda s=settings: s)
    store = policy_runtime.get_store()
    store.import_initial([STD2, STD1], "standard-2", actor="test-init")
    app = FastAPI()
    app.include_router(routes.router)
    app.include_router(admin.router)
    if getattr(settings, "approval_enabled", False):
        app.include_router(approval.router)
    return SimpleNamespace(client=TestClient(app, raise_server_exceptions=False), store=store, settings=settings,
                           tmp=tmp_path, approvals=approval_store.ApprovalStore(tmp_path / "approvals"))


@pytest.fixture
def aenv(tmp_path, monkeypatch):
    env = build(tmp_path, monkeypatch)
    yield env
    for fn in (policy_runtime.get_store, policy_runtime.get_runtime, policy_runtime.legacy_sha256):
        fn.cache_clear()


def warn(env, params=WARN, rid="W1", by="user1"):
    body = {"request_id": rid, "tool": "nmap", "action": "service_detection", "target": "10.99.99.1",
            "parameters": list(params), "requested_by": by}
    r = env.client.post("/api/v1/validate", content=json.dumps(body).encode(), headers=API_AUTH)
    assert r.status_code == 200
    return r.json()


def body_for(rid="W1", params=WARN, by="user1", codes=None, target="10.99.99.1", tool="nmap",
             action="service_detection"):
    return {"request_id": rid,
            "command": {"tool": tool, "action": action, "target": target, "parameters": list(params)},
            "approved_by": by, "acknowledged_reason_codes": codes if codes is not None else CODES[params]}


CODES = {WARN: ["PARAM_VALUE_NEEDS_REVIEW", "RISK_MEDIUM"]}


def post(env, body, headers=APPROVAL_AUTH, raw=None):
    content = raw if raw is not None else json.dumps(body).encode()
    return env.client.post("/api/v1/approve", content=content, headers=headers)


def codes_of(resp):
    return [d["code"] for d in resp["reason_details"]]


# ---------------------------------------------------------------- recording WARNINGs

def test_warning_is_recorded_open_and_marked_approvable(aenv):
    r = warn(aenv)
    assert r["decision"] == "WARNING" and r["approvable"] is True and r["execution_allowed"] is False
    assert "authorization" in r and r["authorization"] is None
    record = aenv.approvals.get("W1")
    assert record["status"] == "open" and record["requested_by"] == "user1"
    assert record["reason_codes"] == codes_of(r) and record["profile_id"] == "standard-2"
    assert record["expires_at"] - record["created_at"] == 300
    assert "parameters" not in record and "target" not in record            # command text is not stored
    lines = [json.loads(x) for x in (aenv.tmp / "approvals" / "audit.jsonl").read_text().splitlines()]
    assert lines[0]["action"] == "warning_created" and lines[0]["request_id"] == "W1"


def test_allow_and_deny_create_no_record_and_no_flag(aenv):
    a = validate(aenv.client, params=ALLOW, rid="A1").json()
    d = validate(aenv.client, params=DENY, rid="D1").json()
    assert a["decision"] == "ALLOW" and "approvable" not in a and a["authorization"]
    assert d["decision"] == "DENY" and "approvable" not in d
    assert aenv.approvals.get("A1") is None and aenv.approvals.get("D1") is None
    for rid, params in (("A1", ALLOW), ("D1", DENY)):                      # a valid id that is not a WARNING
        r = post(aenv, body_for(rid, params, codes=[]))
        assert r.status_code == 404 and r.json()["error"] == "not_found"


def test_non_approvable_code_marks_the_warning_and_blocks_approval(aenv, monkeypatch):
    monkeypatch.setattr(approval, "NOT_APPROVABLE_CODES", frozenset({"RISK_MEDIUM"}))
    r = warn(aenv)
    assert r["decision"] == "WARNING" and r["approvable"] is False
    out = post(aenv, body_for(codes=codes_of(r)))
    assert out.status_code == 403 and out.json()["error"] == "not_approvable"
    assert "authorization" not in out.json()


# ---------------------------------------------------------------- successful approval

def approve_ok(env, params=WARN, rid="W1", by="user1"):
    r = warn(env, params, rid, by)
    out = post(env, body_for(rid, params, by, codes_of(r)))
    assert out.status_code == 200, out.text
    return r, out.json()


def test_successful_approval_issues_a_bound_v3_authorization(aenv):
    r, out = approve_ok(aenv)
    assert out["approved"] and out["kind"] == "approval" and out["approval_of"] == "W1"
    assert out["approved_by"] == "user1" and out["profile_id"] == "standard-2"
    token = out["authorization"]
    assert token["auth_version"] == 3 and token["kind"] == "approval"
    assert out["expires_at"] == token["expires_at"]
    args = dict(approval_of="W1", approved_by="user1", tool="nmap", action="service_detection",
                target="10.99.99.1", parameters=list(WARN), policy_version=out["policy_version"],
                profile_id="standard-2", policy_sha256=out["policy_sha256"], secret=SIGN_SECRET)
    assert verify_approval_authorization(token, **args)
    for change in (dict(approval_of="W2"), dict(approved_by="user2"), dict(tool="ping"), dict(action="port_scan"),
                   dict(target="10.99.99.2"), dict(parameters=["-sV", "-p", "1-2001"]),
                   dict(policy_version="9.9.9"), dict(profile_id="standard-1"), dict(policy_sha256="0" * 64)):
        assert not verify_approval_authorization(token, **{**args, **change}), change
    assert not verify_approval_authorization({**token, "kind": "other"}, **args)
    assert not verify_approval_authorization({**token, "approved_by": "user2"}, **args)
    assert not verify_approval_authorization(token, **{**args, "now": token["expires_at"] + 1})
    audit = [json.loads(x) for x in (aenv.tmp / "approvals" / "audit.jsonl").read_text().splitlines()]
    assert [a["action"] for a in audit] == ["warning_created", "approval_granted"]
    assert audit[1]["actor"] == "user1" and audit[1]["command_sha256"] and audit[1]["policy_changed"] is False
    assert aenv.approvals.get("W1")["status"] == "approved"


def test_approval_and_allow_authorizations_are_not_interchangeable(aenv):
    r, out = approve_ok(aenv)
    v3 = out["authorization"]
    base = dict(request_id="W1", tool="nmap", action="service_detection", target="10.99.99.1",
                parameters=list(WARN), policy_version=out["policy_version"], secret=SIGN_SECRET)
    assert not verify_authorization(v3, **base, profile_id="standard-2", policy_sha256=out["policy_sha256"])
    assert not verify_authorization(v3, **base)
    allow = validate(aenv.client, params=ALLOW, rid="A9").json()["authorization"]
    assert "auth_version" not in allow                                  # v1 ALLOW, unchanged
    args = dict(approval_of="A9", approved_by="user1", tool="nmap", action="service_detection",
                target="10.99.99.1", parameters=list(ALLOW), policy_version="2.1.0", profile_id="standard-2",
                policy_sha256="0" * 64, secret=SIGN_SECRET)
    assert not verify_approval_authorization(allow, **args)
    v1 = create_authorization("A9", "nmap", "service_detection", "10.99.99.1", list(ALLOW), "2.1.0",
                              secret=SIGN_SECRET, ttl_seconds=60)
    v2 = create_authorization("A9", "nmap", "service_detection", "10.99.99.1", list(ALLOW), "2.1.0",
                              secret=SIGN_SECRET, ttl_seconds=60, profile_id="standard-2", policy_sha256="0" * 64)
    assert not verify_approval_authorization(v1, **args) and not verify_approval_authorization(v2, **args)
    assert verify_authorization(v1, "A9", "nmap", "service_detection", "10.99.99.1", list(ALLOW), "2.1.0",
                                secret=SIGN_SECRET)
    assert set(v1.model_dump(exclude_none=True)) == {"issued_at", "expires_at", "algorithm", "signature"}
    assert set(v2.model_dump(exclude_none=True)) == {"issued_at", "expires_at", "algorithm", "signature",
                                                     "auth_version"}
    assert canonical_string_v3("approval", "W", "u", "nmap", "a", "t", [], "1", "p", "h", 1, 2).startswith("2:v3|")


def test_a_v3_token_with_a_forged_version_does_not_verify_as_v2():
    token = create_approval_authorization("W1", "user1", "nmap", "service_detection", "10.99.99.1", ["-sV"],
                                          "2.1.0", "standard-2", "0" * 64, secret=SIGN_SECRET, ttl_seconds=60,
                                          now=1000)
    forged = token.model_copy(update={"auth_version": 2})
    assert not verify_authorization(forged, "W1", "nmap", "service_detection", "10.99.99.1", ["-sV"], "2.1.0",
                                    now=1010, secret=SIGN_SECRET, profile_id="standard-2", policy_sha256="0" * 64)


# ---------------------------------------------------------------- refusals

def test_second_approval_is_409(aenv):
    r, out = approve_ok(aenv)
    again = post(aenv, body_for(codes=codes_of(r)))
    assert again.status_code == 409 and again.json()["error"] == "already_approved"
    assert "authorization" not in again.json()


def test_concurrent_approvals_issue_exactly_one(aenv):
    r = warn(aenv)
    raw = json.dumps(body_for(codes=codes_of(r))).encode()
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: approval._approve(raw), range(16)))
    assert sorted(s for s, _ in results).count(200) == 1
    assert {s for s, _ in results} <= {200, 409}


def test_unknown_request_id(aenv):
    out = post(aenv, body_for("NOPE", codes=["X"]))
    assert out.status_code == 404 and out.json()["error"] == "not_found"


@pytest.mark.parametrize("change", [
    dict(tool="whois"), dict(action="port_scan"), dict(target="192.0.2.1"),
    dict(params=("-sV", "-p", "1-2001")), dict(params=("-sV", "-p", "1-2000", "-Pn")), dict(params=("-sV", "-p")),
])
def test_command_that_differs_is_refused(aenv, change):
    r = warn(aenv)
    kw = dict(codes=codes_of(r))
    kw.update({k: v for k, v in change.items() if k != "params"})
    body = body_for(**kw)
    if "params" in change:
        body["command"]["parameters"] = list(change["params"])
    out = post(aenv, body)
    assert out.status_code in (403, 409) and out.json()["error"] in ("command_mismatch", "now_denied")
    assert "authorization" not in out.json()
    assert aenv.approvals.get("W1")["status"] == "open"                       # a refusal does not consume it


def test_expired_warning_cannot_be_approved(aenv, monkeypatch):
    r = warn(aenv)
    created = aenv.approvals.get("W1")["created_at"]
    monkeypatch.setattr(approval_store, "now", lambda: created + 299)               # last second of the window
    assert post(aenv, body_for(codes=codes_of(r))).status_code == 200
    r2 = warn(aenv, rid="W2")
    created2 = aenv.approvals.get("W2")["created_at"]
    monkeypatch.setattr(approval_store, "now", lambda: created2 + 300)              # window over
    out = post(aenv, body_for("W2", codes=codes_of(r2)))
    assert out.status_code == 410 and out.json()["error"] == "expired"
    assert aenv.approvals.get("W2")["status"] == "expired"
    assert "approval_expired" in (aenv.tmp / "approvals" / "audit.jsonl").read_text()
    again = post(aenv, body_for("W2", codes=codes_of(r2)))
    assert again.status_code == 410


def test_now_denied_after_the_profile_becomes_stricter(aenv):
    r = warn(aenv, A_FLAG)
    activate = {"reason": "ketat", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}}
    assert admin_call(aenv.client, "POST", "/policies/standard-1/1.0.0/activate", activate).status_code == 200
    out = post(aenv, body_for(params=A_FLAG, codes=codes_of(r)))
    assert out.status_code == 403 and out.json()["error"] == "now_denied"
    assert "authorization" not in out.json() and aenv.approvals.get("W1")["status"] == "open"


def test_changed_policy_is_evaluated_with_the_active_one_and_recorded(aenv):
    r = warn(aenv, T4)
    activate = {"reason": "ketat", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}}
    assert admin_call(aenv.client, "POST", "/policies/standard-1/1.0.0/activate", activate).status_code == 200
    out = post(aenv, body_for(params=T4, codes=codes_of(r)))
    assert out.status_code == 200 and out.json()["profile_id"] == "standard-1" and out.json()["policy_changed"]
    assert '"policy_changed":true' in (aenv.tmp / "approvals" / "audit.jsonl").read_text()


def test_reasons_changed_and_unacknowledged_reasons_are_refused(aenv):
    r = warn(aenv)
    for wrong in ([], ["RISK_MEDIUM"], codes_of(r) + ["RISK_HIGH"], ["X"]):
        out = post(aenv, body_for(codes=wrong))
        assert out.status_code == 409 and out.json()["error"] == "reasons_changed"
        assert [d["code"] for d in out.json()["reason_details"]] == codes_of(r)
    # the stored reasons differ from the current ones (record edited on disk): still refused
    path = aenv.tmp / "approvals" / "W1.json"
    record = json.loads(path.read_text())
    record["reason_codes"] = ["RISK_MEDIUM"]
    path.write_text(json.dumps(record))
    out = post(aenv, body_for(codes=codes_of(r)))
    assert out.status_code == 409 and out.json()["error"] == "reasons_changed"


def test_only_the_requester_may_approve(aenv):
    r = warn(aenv)
    out = post(aenv, body_for(by="someone", codes=codes_of(r)))
    assert out.status_code == 409 and out.json()["error"] == "approver_mismatch"


def test_approver_may_differ_when_the_setting_is_off(tmp_path, monkeypatch):
    env = build(tmp_path, monkeypatch, approval_require_same_requester=False)
    r = warn(env)
    assert post(env, body_for(by="someone", codes=codes_of(r))).status_code == 200


@pytest.mark.parametrize("bad", [
    b"not json", b"[]", b"{}", json.dumps({"request_id": "W1"}).encode(),
    json.dumps({**body_for(codes=[]), "extra": 1}).encode(),
    json.dumps({**body_for(codes=[]), "approved_by": "has space"}).encode(),
    json.dumps({**body_for(codes=[]), "request_id": "../etc"}).encode(),
    json.dumps({**body_for(codes=[]), "acknowledged_reason_codes": "RISK_MEDIUM"}).encode(),
    json.dumps({**body_for(codes=[]), "acknowledged_reason_codes": [1]}).encode(),
])
def test_malformed_bodies_are_400(aenv, bad):
    warn(aenv)
    out = post(aenv, None, raw=bad)
    assert out.status_code == 400 and out.json()["error"] == "invalid_request"


def test_oversized_body_is_413(aenv):
    assert post(aenv, None, raw=b"x" * (20 * 1024)).status_code == 413


# ---------------------------------------------------------------- authentication

def test_tokens_are_not_interchangeable(aenv):
    r = warn(aenv)
    body = body_for(codes=codes_of(r))
    for headers in ({}, API_AUTH, ADMIN_AUTH, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic abc"}):
        out = post(aenv, body, headers=headers)
        assert out.status_code == 401 and out.json()["error"] == "unauthorized"
    assert aenv.approvals.get("W1")["status"] == "open"
    assert validate(aenv.client, params=ALLOW, rid="X1", headers=APPROVAL_AUTH).status_code == 401
    assert admin_call(aenv.client, "GET", "/active", headers=APPROVAL_AUTH).status_code == 401
    assert post(aenv, body).status_code == 200


# ---------------------------------------------------------------- feature off

def test_disabled_means_no_route_no_record_no_flag(tmp_path, monkeypatch):
    env = build(tmp_path, monkeypatch, enabled=False)
    r = warn(env)
    assert r["decision"] == "WARNING" and "approvable" not in r
    assert not (tmp_path / "approvals").exists()
    assert post(env, body_for(codes=codes_of(r))).status_code == 404


# ---------------------------------------------------------------- fail closed

def test_unwritable_store_gives_a_warning_that_cannot_be_approved(tmp_path, monkeypatch):
    (tmp_path / "blocker").write_text("a file, not a directory")
    env = build(tmp_path, monkeypatch)
    object.__setattr__(env.settings, "approval_data_dir", tmp_path / "blocker" / "approvals")
    r = warn(env)
    assert r["decision"] == "WARNING" and r["approvable"] is False and r["execution_allowed"] is False
    out = post(env, body_for(codes=codes_of(r)))
    assert out.status_code in (404, 503) and "authorization" not in out.json()


def test_corrupt_record_is_503_without_authorization(aenv):
    r = warn(aenv)
    (aenv.tmp / "approvals" / "W1.json").write_text("{broken")
    out = post(aenv, body_for(codes=codes_of(r)))
    assert out.status_code == 503 and out.json()["error"] == "approval_unavailable"
    assert "authorization" not in out.json()


def test_duplicate_request_id_is_not_approvable(aenv):
    warn(aenv)
    second = warn(aenv)                                  # same request_id again
    assert second["decision"] == "WARNING" and second["approvable"] is False


def test_audit_failure_at_creation_removes_the_record(aenv, monkeypatch):
    def boom(self, *a, **k):
        raise approval_store.ApprovalStoreError("audit_failed")
    monkeypatch.setattr(approval_store.ApprovalStore, "audit", boom)
    r = warn(aenv)
    assert r["approvable"] is False and aenv.approvals.get("W1") is None


def test_audit_failure_when_granting_returns_no_token(aenv, monkeypatch):
    r = warn(aenv)
    real = approval_store.ApprovalStore.audit

    def only_grant_fails(self, action, *a, **k):
        if action == "approval_granted":
            raise approval_store.ApprovalStoreError("audit_failed")
        return real(self, action, *a, **k)
    monkeypatch.setattr(approval_store.ApprovalStore, "audit", only_grant_fails)
    out = post(aenv, body_for(codes=codes_of(r)))
    assert out.status_code == 503 and "authorization" not in out.json()


def test_signing_failure_is_refused(aenv, monkeypatch):
    r = warn(aenv)
    monkeypatch.setattr(approval, "create_approval_authorization",
                        lambda **k: (_ for _ in ()).throw(signing.SigningError("x")))
    out = post(aenv, body_for(codes=codes_of(r)))
    assert out.status_code == 503 and out.json()["error"] == "signing_failed"
    assert aenv.approvals.get("W1")["status"] == "open"


def test_policy_unavailable_denies_the_approval(aenv):
    r = warn(aenv)
    aenv.store.pointer_path.write_text("garbage")
    out = post(aenv, body_for(codes=codes_of(r)))
    assert out.status_code == 403 and out.json()["error"] == "now_denied"


def test_cleanup_removes_old_expired_records_only(aenv):
    warn(aenv, rid="OLD")
    warn(aenv, rid="NEW")
    expires = aenv.approvals.get("OLD")["expires_at"]
    assert aenv.approvals.cleanup(expires + approval_store.RETAIN_SECONDS) == 0
    assert aenv.approvals.cleanup(expires + approval_store.RETAIN_SECONDS + 5) == 2
    assert aenv.approvals.get("OLD") is None


# ---------------------------------------------------------------- differential: decisions unchanged

def random_commands(n, seed=7):
    rng = random.Random(seed)
    flags = ["-sV", "-sS", "-A", "-T", "4", "-p", "80", "1-2000", "1-6000", "-Pn", "-O", "--script", "default",
             "version", "-F", "--top-ports", "100", "-v", "-oN", "x", "-sn"]
    tools = [("nmap", "service_detection"), ("nmap", "port_scan"), ("ping", "connectivity_check"),
             ("whois", "domain_lookup"), ("dig", "dns_lookup"), ("rm", "x")]
    out = []
    for i in range(n):
        tool, action = rng.choice(tools)
        out.append({"request_id": f"R{i}", "tool": tool, "action": action,
                    "target": rng.choice(["10.99.99.1", "192.0.2.1", "8.8.8.8", "example.com"]),
                    "parameters": [rng.choice(flags) for _ in range(rng.randint(0, 5))], "requested_by": "user1"})
    return out


def test_feature_on_or_off_never_changes_decisions(tmp_path, monkeypatch):
    commands = random_commands(1500)
    results = {}
    for enabled in (False, True):
        (tmp_path / str(enabled)).mkdir()
        env = build(tmp_path / str(enabled), monkeypatch, enabled=enabled)
        out = []
        for c in commands:
            r = env.client.post("/api/v1/validate", content=json.dumps(c).encode(), headers=API_AUTH).json()
            out.append(r)
        results[enabled] = out
        for fn in (policy_runtime.get_store, policy_runtime.get_runtime, policy_runtime.legacy_sha256):
            fn.cache_clear()
    differences = 0
    kinds = set()
    for off, on in zip(results[False], results[True]):
        on = dict(on)
        flag = on.pop("approvable", None)
        kinds.add(off["decision"])
        assert "approvable" not in off
        if off["decision"] == "WARNING":
            assert flag in (True, False)
        else:
            assert flag is None
        for key in ("authorization", "issued_at"):
            off = {k: v for k, v in off.items() if k != key}
            on = {k: v for k, v in on.items() if k != key}
        differences += off != on
    assert differences == 0 and kinds == {"ALLOW", "WARNING", "DENY"}


# ---------------------------------------------------------------- configuration

def base_values(**kw):
    values = dict(_env_file=None, api_secret=API_SECRET, signing_secret=SIGN_SECRET)
    values.update(kw)
    return values


def test_config_defaults_and_validation():
    s = Settings(**base_values())
    assert s.approval_enabled is False and s.approval_api_secret is None and s.approval_window_seconds == 300
    assert s.approval_require_same_requester is True
    with pytest.raises(ValidationError):
        Settings(**base_values(approval_enabled=True))                                     # needs the token
    for bad in ("short", API_SECRET, SIGN_SECRET, "replace-with-" + "x" * 30):
        with pytest.raises(ValidationError):
            Settings(**base_values(approval_api_secret=bad))
    with pytest.raises(ValidationError):
        Settings(**base_values(approval_api_secret="m" * 40, admin_api_secret="m" * 40))
    with pytest.raises(ValidationError):
        Settings(**base_values(approval_window_seconds=10))
    ok = Settings(**base_values(approval_enabled=True, approval_api_secret=APPROVAL_SECRET))
    assert ok.approval_data_dir.is_absolute()


def test_validate_works_with_an_old_config_that_lacks_the_approval_settings(tmp_path, monkeypatch):
    env = build(tmp_path, monkeypatch, enabled=False)
    old = SimpleNamespace(**{k: v for k, v in vars(env.settings).items() if not k.startswith("approval")})
    for module in (routes, security):
        monkeypatch.setattr(module, "get_settings", lambda s=env.settings: SimpleNamespace(
            **{k: getattr(s, k) for k in ("api_secret", "signing_secret", "auth_ttl_seconds", "policy_store_enabled",
                                          "auth_version_issue", "history_log_path")}))
    monkeypatch.setattr(history_logger, "get_settings", lambda: env.settings)
    r = validate(env.client, params=WARN, rid="OLD1").json()
    assert r["decision"] == "WARNING" and "approvable" not in r
