"""
Signed authorization decision.

Setiap ALLOW membawa tanda tangan HMAC-SHA256 yang mengikat:
request_id, tool, action, target, parameters, policy_version, dan masa berlaku.

- Secret terpisah dari API_SECRET (SIGNING_SECRET).
- Kanonikalisasi tanpa ambiguitas: setiap field dikodekan "panjang:isi".
- Fail-closed: gagal menandatangani -> exception terkontrol (pemanggil menurunkan
  ke DENY); verifikasi tidak pernah melempar exception dan mengembalikan False.
"""

import hashlib
import hmac
import json
import time
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.core.config import get_settings

ALGORITHM = "HMAC-SHA256"
VERSION = "v1"
VERSION_V2 = "v2"
VERSION_V3 = "v3"
KIND_APPROVAL = "approval"
CLOCK_SKEW_SECONDS = 5


class SigningError(Exception):
    """Tanda tangan tidak dapat dibuat."""


class AuthorizationToken(BaseModel):
    model_config = ConfigDict(extra="forbid")

    issued_at: int
    expires_at: int
    algorithm: str = ALGORITHM
    signature: str
    # Absent on v1 tokens (the v1 JSON shape is unchanged); 2 on tokens that also bind
    # profile_id and policy_sha256.
    auth_version: int | None = None
    # Approval authorizations (auth_version 3) only; absent (and excluded from the JSON) on v1/v2.
    kind: str | None = None
    approval_of: str | None = None
    approved_by: str | None = None


def _field(value: str) -> str:
    return f"{len(value)}:{value}"


def canonical_string(
    request_id: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    issued_at: int,
    expires_at: int,
) -> str:
    params_json = json.dumps(list(parameters), ensure_ascii=True, separators=(",", ":"))
    parts = [
        VERSION,
        request_id,
        tool,
        action,
        target,
        params_json,
        policy_version,
        str(issued_at),
        str(expires_at),
    ]
    return "|".join(_field(p) for p in parts)


def canonical_string_v2(
    request_id: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    profile_id: str,
    policy_sha256: str,
    issued_at: int,
    expires_at: int,
) -> str:
    """v2: the v1 fields plus profile_id and policy_sha256 (after policy_version), prefix "v2"."""
    params_json = json.dumps(list(parameters), ensure_ascii=True, separators=(",", ":"))
    parts = [VERSION_V2, request_id, tool, action, target, params_json, policy_version,
             profile_id, policy_sha256, str(issued_at), str(expires_at)]
    return "|".join(_field(p) for p in parts)


def canonical_string_v3(
    kind: str,
    approval_of: str,
    approved_by: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    profile_id: str,
    policy_sha256: str,
    issued_at: int,
    expires_at: int,
) -> str:
    """v3 (human approval of a WARNING): kind, approval_of (the WARNING request_id) and approved_by are signed
    together with the command, profile and policy hash. The "v3" prefix keeps it apart from v1/v2."""
    params_json = json.dumps(list(parameters), ensure_ascii=True, separators=(",", ":"))
    parts = [VERSION_V3, kind, approval_of, approved_by, tool, action, target, params_json, policy_version,
             profile_id, policy_sha256, str(issued_at), str(expires_at)]
    return "|".join(_field(p) for p in parts)


def _sign(message: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def create_authorization(
    request_id: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    now: int | None = None,
    ttl_seconds: int | None = None,
    secret: str | None = None,
    profile_id: str | None = None,
    policy_sha256: str | None = None,
) -> AuthorizationToken:
    """Membuat otorisasi bertanda tangan. Gagal -> SigningError.
    With profile_id AND policy_sha256 the token is v2 (binds both); otherwise v1."""
    try:
        settings = get_settings() if (secret is None or ttl_seconds is None) else None
        key = secret if secret is not None else settings.signing_secret.get_secret_value()
        ttl = ttl_seconds if ttl_seconds is not None else settings.auth_ttl_seconds
        if not key or ttl <= 0:
            raise ValueError("konfigurasi tanda tangan tidak valid")
        issued = int(time.time()) if now is None else int(now)
        expires = issued + int(ttl)
        if profile_id is not None or policy_sha256 is not None:
            if not (profile_id and policy_sha256):
                raise ValueError("v2 membutuhkan profile_id dan policy_sha256")
            message = canonical_string_v2(request_id, tool, action, target, parameters, policy_version,
                                          profile_id, policy_sha256, issued, expires)
            return AuthorizationToken(issued_at=issued, expires_at=expires, signature=_sign(message, key),
                                      auth_version=2)
        message = canonical_string(
            request_id, tool, action, target, parameters, policy_version, issued, expires
        )
        return AuthorizationToken(
            issued_at=issued, expires_at=expires, signature=_sign(message, key)
        )
    except Exception as exc:
        raise SigningError("gagal membuat otorisasi") from exc


def verify_authorization(
    token: Any,
    request_id: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    now: int | None = None,
    secret: str | None = None,
    profile_id: str | None = None,
    policy_sha256: str | None = None,
) -> bool:
    """Memverifikasi tanda tangan, kecocokan field, dan masa berlaku. Tidak pernah melempar.
    v1 tokens (no auth_version) verify as before; v2 tokens also need profile_id and policy_sha256."""
    try:
        if isinstance(token, dict):
            token = AuthorizationToken.model_validate(token)
        if not isinstance(token, AuthorizationToken) or token.algorithm != ALGORITHM:
            return False
        key = secret if secret is not None else get_settings().signing_secret.get_secret_value()
        if not key:
            return False

        current = int(time.time()) if now is None else int(now)
        if token.expires_at <= token.issued_at:
            return False
        if current >= token.expires_at:
            return False
        if token.issued_at > current + CLOCK_SKEW_SECONDS:
            return False

        if token.auth_version == 2:
            if not (profile_id and policy_sha256):
                return False
            message = canonical_string_v2(
                request_id, tool, action, target, parameters, policy_version,
                profile_id, policy_sha256, token.issued_at, token.expires_at)
        elif token.auth_version is None or token.auth_version == 1:
            message = canonical_string(
                request_id, tool, action, target, parameters, policy_version,
                token.issued_at, token.expires_at,
            )
        else:
            return False
        expected = _sign(message, key)
        return hmac.compare_digest(expected.encode("ascii"), token.signature.encode("ascii", "replace"))
    except Exception:
        return False


def create_approval_authorization(
    approval_of: str,
    approved_by: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    profile_id: str,
    policy_sha256: str,
    now: int | None = None,
    ttl_seconds: int | None = None,
    secret: str | None = None,
) -> AuthorizationToken:
    """Approval authorization (auth_version 3, kind "approval"). Gagal -> SigningError; never falls back."""
    try:
        settings = get_settings() if (secret is None or ttl_seconds is None) else None
        key = secret if secret is not None else settings.signing_secret.get_secret_value()
        ttl = ttl_seconds if ttl_seconds is not None else settings.auth_ttl_seconds
        if not key or ttl <= 0 or not (approval_of and approved_by and profile_id and policy_sha256):
            raise ValueError("konfigurasi tanda tangan tidak valid")
        issued = int(time.time()) if now is None else int(now)
        expires = issued + int(ttl)
        message = canonical_string_v3(KIND_APPROVAL, approval_of, approved_by, tool, action, target, parameters,
                                      policy_version, profile_id, policy_sha256, issued, expires)
        return AuthorizationToken(issued_at=issued, expires_at=expires, signature=_sign(message, key),
                                  auth_version=3, kind=KIND_APPROVAL, approval_of=approval_of,
                                  approved_by=approved_by)
    except Exception as exc:
        raise SigningError("gagal membuat otorisasi persetujuan") from exc


def verify_approval_authorization(
    token: Any,
    approval_of: str,
    approved_by: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    profile_id: str,
    policy_sha256: str,
    now: int | None = None,
    secret: str | None = None,
) -> bool:
    """True only for an auth_version 3 token of kind "approval" whose signature, fields and lifetime match.
    v1/v2 (ALLOW) tokens never verify here, and v3 tokens never verify in verify_authorization. Never raises."""
    try:
        if isinstance(token, dict):
            token = AuthorizationToken.model_validate(token)
        if not isinstance(token, AuthorizationToken) or token.algorithm != ALGORITHM:
            return False
        if token.auth_version != 3 or token.kind != KIND_APPROVAL \
                or token.approval_of != approval_of or token.approved_by != approved_by:
            return False
        key = secret if secret is not None else get_settings().signing_secret.get_secret_value()
        if not key:
            return False
        current = int(time.time()) if now is None else int(now)
        if token.expires_at <= token.issued_at or current >= token.expires_at \
                or token.issued_at > current + CLOCK_SKEW_SECONDS:
            return False
        message = canonical_string_v3(KIND_APPROVAL, approval_of, approved_by, tool, action, target, parameters,
                                      policy_version, profile_id, policy_sha256, token.issued_at, token.expires_at)
        return hmac.compare_digest(_sign(message, key).encode("ascii"), token.signature.encode("ascii", "replace"))
    except Exception:
        return False
