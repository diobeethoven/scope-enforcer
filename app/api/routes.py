"""
API routes Scope Enforcer.

POST /api/v1/validate : autentikasi -> evaluate -> log_outcome -> response
GET  /health          : status minimal, tanpa informasi sensitif

Request cacat tetap menjadi keputusan DENY yang tercatat (bukan 422),
karena body dibaca mentah dan diserahkan ke Decision Engine.
Kecuali 401/413/500, setiap response berupa ValidationResponse dengan HTTP 200.
"""

import json
from dataclasses import replace
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.core.policy import get_policy
from app.core.policy_runtime import get_runtime, legacy_sha256
from app.core.security import BodyTooLarge, is_authenticated, read_limited_body
from app.core.signing import SigningError, create_authorization
from app.schemas.response_schema import (
    Decision,
    ErrorResponse,
    RiskLevel,
    ValidationResponse,
    make_detail,
)
from app.services.decision_engine import evaluate, policy_unavailable_outcome
from app.services.history_logger import log_outcome
from app.services.session_guard import apply_session_rules

router = APIRouter()

NO_STORE = {"Cache-Control": "no-store"}


def _store_enabled() -> bool:
    """Policy store switch. An older config without the setting means OFF (the old behaviour)."""
    return bool(getattr(get_settings(), "policy_store_enabled", False))


def _auth_version_issue() -> int:
    """Authorization format to issue; an older config without the setting means v1."""
    return getattr(get_settings(), "auth_version_issue", 1)


def _error(status: int, error: str, detail: str, headers: dict[str, str] | None = None) -> JSONResponse:
    body = ErrorResponse(error=error, detail=detail).model_dump(mode="json")
    return JSONResponse(status_code=status, content=body, headers={**NO_STORE, **(headers or {})})


def _decode(raw: bytes) -> Any:
    """JSON rusak -> None; Decision Engine akan menghasilkan DENY."""
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


SIGNING_FAILURE_REASON = "signing: gagal membuat otorisasi; ditolak (fail-closed)."


def _sign_if_allowed(outcome, response: ValidationResponse) -> ValidationResponse:
    """Hanya ALLOW yang ditandatangani. Gagal menandatangani -> DENY."""
    if response.decision != Decision.ALLOW:
        return response
    try:
        request = outcome.command.request
        bind = {}
        if _auth_version_issue() == 2:
            # auth v2 binds the profile and the policy hash; without them it must NOT fall back
            # to v1 silently: refuse (the ALLOW becomes DENY, fail-closed).
            if not (response.profile_id and response.policy_sha256):
                raise ValueError("auth v2 needs profile_id and policy_sha256")
            bind = {"profile_id": response.profile_id, "policy_sha256": response.policy_sha256}
        token = create_authorization(
            request_id=response.request_id,
            tool=request.tool,
            action=request.action,
            target=outcome.command.normalized_target,
            parameters=list(request.parameters),
            policy_version=response.policy_version,
            **bind,
        )
        # exclude_none keeps the v1 token JSON exactly as before (no auth_version key).
        return response.model_copy(update={"authorization": token.model_dump(exclude_none=True)})
    except Exception:
        return ValidationResponse(
            request_id=response.request_id,
            decision=Decision.DENY,
            risk_level=RiskLevel.HIGH,
            execution_allowed=False,
            reasons=list(response.reasons) + [SIGNING_FAILURE_REASON],
            reason_details=list(response.reason_details) + [make_detail("SIGNING_FAILED")],
            checks=list(response.checks),
            validation=response.validation,
            policy_version=response.policy_version,
            profile_id=response.profile_id,
            policy_sha256=response.policy_sha256,
        )


def _stamp(outcome, profile_id: str | None, sha256: str | None):
    response = outcome.response.model_copy(update={"profile_id": profile_id, "policy_sha256": sha256})
    return replace(outcome, response=response)


def _evaluate(data: Any):
    """Evaluate against the ACTIVE policy: (outcome stamped with profile and hash)."""
    if _store_enabled():
        active = get_runtime().current()
        if active is None:
            # Missing/broken/ceiling-violating profile: deny everything, keep serving.
            outcome = policy_unavailable_outcome(data)
        else:
            outcome = _stamp(evaluate(data, active.policy), active.profile_id, active.sha256)
    else:
        outcome = _stamp(evaluate(data), "legacy", legacy_sha256())
    return outcome


def _approval_enabled() -> bool:
    return bool(getattr(get_settings(), "approval_enabled", False))


def _process(data: Any):
    outcome = apply_session_rules(_evaluate(data), data)   # hanya memperketat; off = tidak berubah
    response = log_outcome(outcome)
    response = _sign_if_allowed(outcome, response)
    if response.decision == Decision.WARNING and _approval_enabled():
        from app.api.approval import register_warning
        response = register_warning(outcome, response)
    return response


@router.get("/health")
async def health() -> JSONResponse:
    if _store_enabled():
        # Store mode: a broken profile denies every request (policy_unavailable) but the
        # service stays up, so health reports the process, not the profile.
        return JSONResponse(status_code=200, content={"status": "ok"}, headers=NO_STORE)
    try:
        get_policy()
    except Exception:
        return JSONResponse(status_code=503, content={"status": "unavailable"}, headers=NO_STORE)
    return JSONResponse(status_code=200, content={"status": "ok"}, headers=NO_STORE)


@router.post("/api/v1/validate")
async def validate(request: Request) -> JSONResponse:
    # 1. Autentikasi (sebelum body dibaca)
    if not is_authenticated(request.headers.get("authorization")):
        return _error(
            401,
            "unauthorized",
            "Autentikasi diperlukan atau tidak valid.",
            {"WWW-Authenticate": "Bearer"},
        )

    # 2. Baca body dengan batas ukuran
    try:
        raw = await read_limited_body(request)
    except BodyTooLarge:
        return _error(413, "payload_too_large", "Ukuran request melebihi batas.")
    except Exception:
        return _error(400, "bad_request", "Request tidak dapat dibaca.")

    # 3-5. Parse JSON, evaluasi, catat
    try:
        response = await run_in_threadpool(_process, _decode(raw))
        content = response.model_dump(mode="json")
        if content.get("approvable") is None:
            content.pop("approvable", None)      # feature off: the response is exactly as before
        return JSONResponse(
            status_code=200,
            content=content,
            headers=NO_STORE,
        )
    except Exception:
        return _error(500, "internal_error", "Terjadi kesalahan internal.")
