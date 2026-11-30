"""
Admin API (/admin/v1): upload, validate, activate, archive, trash and audit policy versions.

Authentication: a bearer token SEPARATE from the validation token (ADMIN_API_SECRET), plus an
optional source-IP allow-list. The validation token cannot call this API and the admin token
cannot call /api/v1/validate. The audit actor comes from the optional X-Admin-Actor header
(a label chosen by the caller; sanitised, default "laravel-admin"); it is never a secret.
Only mounted when POLICY_STORE_ENABLED=true.
"""

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.core.guidance import GUIDANCE
from app.core.policy_runtime import get_runtime, get_store
from app.core.policy_store import StoreError, clean_actor
from app.core.security import BodyTooLarge, extract_bearer_token, read_limited_body, verify_token
from app.schemas.response_schema import ErrorResponse

router = APIRouter(prefix="/admin/v1")
NO_STORE = {"Cache-Control": "no-store"}
MAX_JSON_BODY = 16 * 1024


def _error(status: int, error: str, detail: str, extra: dict[str, Any] | None = None,
           headers: dict[str, str] | None = None) -> JSONResponse:
    body = ErrorResponse(error=error, detail=detail).model_dump(mode="json")
    body.update(extra or {})
    return JSONResponse(status_code=status, content=body, headers={**NO_STORE, **(headers or {})})


def _guard(request: Request) -> JSONResponse | None:
    """None when the caller may use the admin API; otherwise the error response."""
    try:
        settings = get_settings()
        allowed = settings.admin_allowed_ips
        client = request.client.host if request.client else None
        if allowed and client not in allowed:
            return _error(403, "forbidden", "Alamat sumber tidak diizinkan.")
        secret = settings.admin_api_secret
        token = extract_bearer_token(request.headers.get("authorization"))
        if secret is None or token is None or not verify_token(token, secret.get_secret_value()):
            return _error(401, "unauthorized", "Autentikasi diperlukan atau tidak valid.",
                          headers={"WWW-Authenticate": "Bearer"})
        return None
    except Exception:
        return _error(401, "unauthorized", "Autentikasi diperlukan atau tidak valid.")


def _actor(request: Request) -> str:
    return clean_actor(request.headers.get("x-admin-actor"))


async def _json_body(request: Request) -> dict[str, Any]:
    try:
        raw = await read_limited_body(request, MAX_JSON_BODY)
        data = json.loads(raw)
    except BodyTooLarge as exc:
        raise StoreError("payload_too_large", 413, "Ukuran request melebihi batas.") from exc
    except ValueError as exc:
        raise StoreError("bad_request", 400, "Body bukan JSON yang valid.") from exc
    if not isinstance(data, dict):
        raise StoreError("bad_request", 400, "Body harus berupa objek JSON.")
    return data


async def _policy_body(request: Request) -> bytes:
    try:
        return await read_limited_body(request, get_settings().admin_max_upload_bytes)
    except BodyTooLarge as exc:
        raise StoreError("payload_too_large", 413, "Ukuran unggahan melebihi batas.") from exc


async def _run(request: Request, work) -> JSONResponse:
    """Authenticate, run `work` (async, may raise StoreError) and map errors to JSON."""
    denied = _guard(request)
    if denied is not None:
        return denied
    try:
        status, body = await work()
        return JSONResponse(status_code=status, content=body, headers=NO_STORE)
    except StoreError as exc:
        return _error(exc.status, exc.code, exc.detail, exc.extra)
    except Exception:
        return _error(500, "internal_error", "Terjadi kesalahan internal.")


@router.get("/policies")
async def list_policies(request: Request, profile_id: str | None = None, state: str | None = None) -> JSONResponse:
    async def work():
        return 200, {"versions": await run_in_threadpool(get_store().list_versions, profile_id, state)}
    return await _run(request, work)


@router.get("/policies/{profile_id}/{version}")
async def get_policy_version(request: Request, profile_id: str, version: str) -> JSONResponse:
    async def work():
        get_store().check_ids(profile_id, version)
        return 200, await run_in_threadpool(get_store().get_version, profile_id, version)
    return await _run(request, work)


@router.post("/policies")
async def upload_policy(request: Request) -> JSONResponse:
    async def work():
        raw = await _policy_body(request)
        return 201, await run_in_threadpool(get_store().upload, raw, _actor(request))
    return await _run(request, work)


@router.post("/policies/validate")
async def validate_policy(request: Request) -> JSONResponse:
    async def work():
        raw = await _policy_body(request)
        return 200, await run_in_threadpool(get_store().validate, raw, _actor(request))
    return await _run(request, work)


@router.post("/policies/{profile_id}/{version}/activate")
async def activate_policy(request: Request, profile_id: str, version: str) -> JSONResponse:
    async def work():
        body = await _json_body(request)
        reason = body.get("reason")
        expected = body.get("expected_active", "missing")
        if set(body) - {"reason", "expected_active"} or not isinstance(reason, str) or not 1 <= len(reason) <= 200:
            raise StoreError("bad_request", 400, "reason (1-200 karakter) dan expected_active wajib; tanpa field lain.")
        if expected == "missing" or not (expected is None or (
                isinstance(expected, dict) and set(expected) == {"profile_id", "version"}
                and all(isinstance(v, str) for v in expected.values()))):
            raise StoreError("bad_request", 400, "expected_active harus null atau {profile_id, version}.")
        return 200, await run_in_threadpool(
            get_store().activate, profile_id, version, _actor(request), reason, expected)
    return await _run(request, work)


@router.post("/policies/{profile_id}/{version}/archive")
async def archive_policy(request: Request, profile_id: str, version: str) -> JSONResponse:
    async def work():
        return 200, await run_in_threadpool(get_store().archive, profile_id, version, _actor(request))
    return await _run(request, work)


@router.post("/policies/{profile_id}/{version}/trash")
async def trash_policy(request: Request, profile_id: str, version: str) -> JSONResponse:
    async def work():
        return 200, await run_in_threadpool(get_store().trash, profile_id, version, _actor(request))
    return await _run(request, work)


@router.get("/active")
async def active_policy(request: Request) -> JSONResponse:
    async def work():
        def collect():
            try:
                pointer = get_store().read_pointer()
            except StoreError as exc:
                pointer = {"error": exc.code}
            return {"pointer": pointer, "runtime": get_runtime().status()}
        return 200, await run_in_threadpool(collect)
    return await _run(request, work)


@router.get("/audit")
async def audit(request: Request, limit: int = 50, before: int | None = None) -> JSONResponse:
    async def work():
        return 200, await run_in_threadpool(get_store().audit_page, limit, before)
    return await _run(request, work)


@router.get("/guidance")
async def guidance(request: Request) -> JSONResponse:
    async def work():
        return 200, GUIDANCE
    return await _run(request, work)


@router.post("/evaluate")
async def evaluate_dry_run(request: Request) -> JSONResponse:
    async def work():
        body = await _json_body(request)
        command = body.get("command")
        if set(body) != {"profile_id", "version", "command"} or not isinstance(command, dict):
            raise StoreError("bad_request", 400, "Body harus berisi profile_id, version, dan command.")
        store = get_store()
        store.check_ids(body["profile_id"], body["version"])
        return 200, await run_in_threadpool(store.dry_run, body["profile_id"], body["version"], command,
                                            _actor(request))
    return await _run(request, work)
