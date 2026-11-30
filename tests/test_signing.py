import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.signing import (
    AuthorizationToken,
    SigningError,
    canonical_string,
    create_authorization,
    verify_authorization,
)
from app.schemas.response_schema import (
    Decision, RiskLevel, ValidationFlags, ValidationResponse,
)

SECRET = "s" * 40
FIELDS = dict(
    request_id="REQ-001", tool="nmap", action="service_detection",
    target="192.168.100.50", parameters=["-sV"], policy_version="1.0",
)
T0 = 1_700_000_000


def make(**kw):
    return create_authorization(**FIELDS, now=T0, ttl_seconds=60, secret=SECRET, **kw)


def check(token, now=T0 + 10, secret=SECRET, **override):
    return verify_authorization(token, **{**FIELDS, **override}, now=now, secret=secret)


# ---------- valid ----------

def test_valid_authorization_verifies():
    token = make()
    assert token.algorithm == "HMAC-SHA256"
    assert token.expires_at == T0 + 60
    assert len(token.signature) == 64
    assert check(token)


def test_token_accepts_dict_form():
    assert check(make().model_dump())


def test_signature_is_deterministic():
    assert make().signature == make().signature


# ---------- command diubah setelah ALLOW ----------

@pytest.mark.parametrize("override", [
    {"request_id": "REQ-002"},
    {"tool": "whois"},
    {"action": "port_scan"},
    {"target": "192.168.100.51"},
    {"parameters": ["-sV", "-A"]},
    {"parameters": []},
    {"parameters": ["-sV", "-p", "80"]},
    {"policy_version": "2.0"},
])
def test_any_changed_field_invalidates(override):
    assert not check(make(), **override)


def test_parameter_split_ambiguity_is_blocked():
    a = canonical_string("R", "t", "a", "x", ["a|b"], "1", 1, 2)
    b = canonical_string("R", "t", "a", "x", ["a", "b"], "1", 1, 2)
    assert a != b


# ---------- masa berlaku ----------

def test_expired_rejected():
    assert check(make(), now=T0 + 60) is False
    assert check(make(), now=T0 + 61) is False


def test_last_second_still_valid():
    assert check(make(), now=T0 + 59)


def test_future_issued_at_rejected():
    assert not check(make(), now=T0 - 100)


def test_small_clock_skew_tolerated():
    assert check(make(), now=T0 - 3)


def test_tampered_expiry_invalidates():
    token = make().model_dump()
    token["expires_at"] += 3600
    assert not check(token, now=T0 + 120)


# ---------- tanda tangan ----------

def test_wrong_secret_rejected():
    assert not check(make(), secret="x" * 40)


@pytest.mark.parametrize("sig", ["", "0" * 64, "zz", "A" * 64, "\u00e9" * 64])
def test_bad_signature_rejected(sig):
    token = make().model_dump()
    token["signature"] = sig
    assert not check(token)


@pytest.mark.parametrize("garbage", [None, {}, "abc", 123, [], {"signature": "x"}, object()])
def test_garbage_token_rejected(garbage):
    assert check(garbage) is False


def test_wrong_algorithm_rejected():
    token = make().model_dump()
    token["algorithm"] = "none"
    assert not check(token)


def test_extra_token_field_rejected():
    token = make().model_dump()
    token["admin"] = True
    assert not check(token)


def test_verify_never_raises_without_secret(monkeypatch):
    def boom():
        raise RuntimeError("settings rusak")
    monkeypatch.setattr("app.core.signing.get_settings", boom)
    assert verify_authorization(make(), **FIELDS, now=T0 + 1) is False


# ---------- pembuatan gagal ----------

@pytest.mark.parametrize("kw", [dict(secret=""), dict(ttl_seconds=0), dict(ttl_seconds=-5)])
def test_create_fails_closed(kw):
    args = dict(now=T0, ttl_seconds=60, secret=SECRET)
    args.update(kw)
    with pytest.raises(SigningError):
        create_authorization(**FIELDS, **args)


def test_create_fails_when_settings_unavailable(monkeypatch):
    def boom():
        raise RuntimeError("settings rusak")
    monkeypatch.setattr("app.core.signing.get_settings", boom)
    with pytest.raises(SigningError):
        create_authorization(**FIELDS)


# ---------- konfigurasi & skema ----------

def test_signing_secret_differs_from_api_secret():
    s = get_settings()
    assert s.signing_secret.get_secret_value() != s.api_secret.get_secret_value()
    assert str(s.signing_secret) == "**********"


@pytest.mark.parametrize("signing", ["pendek", "replace-with-" + "x" * 40])
def test_weak_signing_secret_rejected(signing):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_secret="a" * 40, signing_secret=signing)


def test_same_secret_rejected():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_secret="a" * 40, signing_secret="a" * 40)


@pytest.mark.parametrize("ttl", [0, 4, 301])
def test_ttl_bounds(ttl):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_secret="a" * 40, signing_secret="b" * 40, auth_ttl_seconds=ttl)


def test_response_rejects_authorization_on_non_allow():
    flags = ValidationFlags(command_valid=True, target_valid=True, tool_valid=True, parameters_valid=True)
    with pytest.raises(ValidationError):
        ValidationResponse(
            request_id="REQ-001", decision=Decision.WARNING, risk_level=RiskLevel.MEDIUM,
            execution_allowed=False, reasons=[], validation=flags, policy_version="1.0",
            authorization={"signature": "x"},
        )
