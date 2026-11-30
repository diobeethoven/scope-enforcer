"""Authorization format v2 (binds profile_id and policy_sha256), compatible with v1."""

import copy

import pytest

from app.core.signing import (
    AuthorizationToken, SigningError, canonical_string, canonical_string_v2, create_authorization,
    verify_authorization,
)
from tests.policy_store_helpers import API_AUTH, SIGN_SECRET, admin_call, env, validate  # noqa: F401

ARGS = dict(request_id="R1", tool="nmap", action="service_detection", target="10.99.99.1",
            parameters=["-sV", "-p", "80"], policy_version="2.1.0")
PROFILE, SHA = "standard-2", "ab" * 32


def v2(**kw):
    return create_authorization(**ARGS, secret=SIGN_SECRET, ttl_seconds=60, now=1000,
                                profile_id=kw.get("profile_id", PROFILE), policy_sha256=kw.get("policy_sha256", SHA))


def verify(token, **kw):
    args = {**ARGS, **kw}
    return verify_authorization(token, args.pop("request_id"), args.pop("tool"), args.pop("action"),
                                args.pop("target"), args.pop("parameters"), args.pop("policy_version"),
                                now=1010, secret=SIGN_SECRET, **{k: v for k, v in args.items()
                                                               if k in ("profile_id", "policy_sha256")})


def test_v2_token_verifies_and_carries_auth_version():
    token = v2()
    assert token.auth_version == 2
    assert verify(token, profile_id=PROFILE, policy_sha256=SHA)


def test_changing_profile_or_hash_invalidates_v2():
    token = v2()
    assert not verify(token, profile_id="standard-1", policy_sha256=SHA)
    assert not verify(token, profile_id=PROFILE, policy_sha256="cd" * 32)
    assert not verify(token)                                              # v2 without the binding fields
    assert not verify(token, profile_id=PROFILE)
    assert not verify(token, policy_sha256=SHA)


def test_v2_is_bound_to_the_command_too():
    token = v2()
    for change in (dict(request_id="R2"), dict(tool="ping"), dict(action="port_scan"), dict(target="10.99.99.2"),
                   dict(parameters=["-sV", "-p", "81"]), dict(policy_version="2.1.1")):
        assert not verify(token, profile_id=PROFILE, policy_sha256=SHA, **change), change


def test_v1_token_is_unchanged_and_still_valid():
    token = create_authorization(**ARGS, secret=SIGN_SECRET, ttl_seconds=60, now=1000)
    assert token.auth_version is None
    assert set(token.model_dump(exclude_none=True)) == {"issued_at", "expires_at", "algorithm", "signature"}
    assert verify(token)
    assert verify(token, profile_id=PROFILE, policy_sha256=SHA)           # extra context is ignored for v1
    known = canonical_string("R1", "nmap", "service_detection", "10.99.99.1", ["-sV", "-p", "80"], "2.1.0", 1000, 1060)
    assert known.startswith("2:v1|")


def test_no_downgrade_or_upgrade_by_editing_the_token():
    token = v2().model_dump(exclude_none=True)
    stripped = {k: v for k, v in token.items() if k != "auth_version"}
    assert not verify(stripped, profile_id=PROFILE, policy_sha256=SHA)    # v2 signature is not a v1 signature
    v1 = create_authorization(**ARGS, secret=SIGN_SECRET, ttl_seconds=60, now=1000).model_dump(exclude_none=True)
    assert not verify({**v1, "auth_version": 2}, profile_id=PROFILE, policy_sha256=SHA)
    assert not verify({**token, "auth_version": 3}, profile_id=PROFILE, policy_sha256=SHA)


def test_signature_prefixes_differ_and_fields_are_length_prefixed():
    one = canonical_string_v2("R", "t", "a", "x", [], "1", "p", "h", 1, 2)
    two = canonical_string("R", "t", "a", "x", [], "1", 1, 2)
    assert one.startswith("2:v2|") and two.startswith("2:v1|") and one != two
    assert canonical_string_v2("R", "t", "a", "x", [], "1", "p|q", "h", 1, 2) != \
           canonical_string_v2("R", "t", "a", "x", [], "1", "p", "q|h", 1, 2)


def test_v2_needs_both_binding_fields_to_be_issued():
    for kw in (dict(profile_id="standard-2"), dict(policy_sha256=SHA), dict(profile_id="", policy_sha256=SHA)):
        with pytest.raises(SigningError):
            create_authorization(**ARGS, secret=SIGN_SECRET, ttl_seconds=60, now=1000, **kw)


def test_expiry_and_skew_still_apply():
    token = v2()
    assert not verify_authorization(token, "R1", "nmap", "service_detection", "10.99.99.1",
                                    ["-sV", "-p", "80"], "2.1.0", now=1060, secret=SIGN_SECRET,
                                    profile_id=PROFILE, policy_sha256=SHA)


# ---------- through the API ----------

def test_api_issues_v1_by_default_and_v2_when_enabled(env):
    body = validate(env.client).json()
    assert body["decision"] == "ALLOW" and "auth_version" not in body["authorization"]
    assert verify_authorization(body["authorization"], "REQ-1", "nmap", "service_detection", "10.99.99.1",
                                ["-sV", "-p", "80"], body["policy_version"], secret=SIGN_SECRET)
    env.settings.auth_version_issue = 2
    body = validate(env.client, rid="REQ-2").json()
    assert body["authorization"]["auth_version"] == 2
    assert verify_authorization(body["authorization"], "REQ-2", "nmap", "service_detection", "10.99.99.1",
                                ["-sV", "-p", "80"], body["policy_version"], secret=SIGN_SECRET,
                                profile_id=body["profile_id"], policy_sha256=body["policy_sha256"])
    assert not verify_authorization(body["authorization"], "REQ-2", "nmap", "service_detection", "10.99.99.1",
                                    ["-sV", "-p", "80"], body["policy_version"], secret=SIGN_SECRET,
                                    profile_id="standard-1", policy_sha256=body["policy_sha256"])


def test_v2_authorization_follows_the_active_profile(env):
    env.settings.auth_version_issue = 2
    first = validate(env.client, params=("-sV", "-p", "80"), rid="A1").json()
    admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate",
               {"reason": "x", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}})
    second = validate(env.client, params=("-sV", "-p", "80"), rid="A2").json()
    assert (first["profile_id"], second["profile_id"]) == ("standard-2", "standard-1")
    assert first["policy_sha256"] != second["policy_sha256"]
    # a token from one profile does not verify against the other profile's hash
    assert not verify_authorization(first["authorization"], "A1", "nmap", "service_detection", "10.99.99.1",
                                    ["-sV", "-p", "80"], first["policy_version"], secret=SIGN_SECRET,
                                    profile_id=second["profile_id"], policy_sha256=second["policy_sha256"])


def test_api_never_issues_v2_when_the_hash_is_unknown(env, monkeypatch):
    """auth v2 without a policy hash cannot be issued: the ALLOW becomes DENY (fail-closed)."""
    from app.api import routes
    env.settings.auth_version_issue = 2
    monkeypatch.setattr(routes, "_stamp", lambda outcome, profile_id, sha: outcome)
    body = validate(env.client, rid="B1").json()
    assert body["decision"] == "DENY" and body["authorization"] is None
    assert "SIGNING_FAILED" in [d["code"] for d in body["reason_details"]]
