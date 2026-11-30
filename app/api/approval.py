"""
Human approval of WARNING decisions (Phase 4).  POST /api/v1/approve

Mounted only when APPROVAL_ENABLED=true (otherwise the route does not exist: 404). It uses its OWN
bearer token (APPROVAL_API_SECRET): the validation and admin tokens get 401 here and the approval
token gets 401 on /api/v1/validate and /admin/v1.

The route never decides anything new. It re-evaluates the SAME command with the normal engine
(`routes._evaluate`) against the policy that is active NOW, and only a command that is still a WARNING
with the same reasons, and that VM 2 itself recorded as an open WARNING, can be approved. DENY is never
approvable. A granted approval is an auth_version 3 authorization (kind "approval"), single use (one open
record, one transition), valid for AUTH_TTL_SECONDS. Everything fails closed: any error = no authorization.
"""

import json
import logging
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from app.api import routes
from app.core import approval_store as store_mod
from app.core.approval_store import ApprovalStore, ApprovalStoreError, command_hash
from app.core.config import get_settings
from app.core.reason_codes import NOT_APPROVABLE_CODES
from app.core.security import BodyTooLarge, is_approval_authenticated, read_limited_body
from app.core.signing import SigningError, create_approval_authorization
from app.schemas.command_schema import ACTION_PATTERN, REQUESTED_BY_PATTERN, REQUEST_ID_PATTERN
from app.schemas.response_schema import Decision, ErrorResponse

import re

log = logging.getLogger("scope_enforcer.approval")
router = APIRouter()
NO_STORE = {"Cache-Control": "no-store"}
_REQ_ID = re.compile(REQUEST_ID_PATTERN)
_APPROVER = re.compile(REQUESTED_BY_PATTERN)
MAX_ACK_CODES = 30


def _store() -> ApprovalStore:
    return ApprovalStore(get_settings().approval_data_dir)


def _window() -> int:
    return int(getattr(get_settings(), "approval_window_seconds", 300))


def _reason_codes(response) -> list[str]:
    return [d.code for d in response.reason_details]


# ---------------------------------------------------------------- called by /api/v1/validate

def register_warning(outcome, response):
    """Record an open WARNING and set `approvable`. Never raises; any failure = approvable False
    (the WARNING itself is unchanged: it is still not executed)."""
    try:
        codes = _reason_codes(response)
        approvable = not any(c in NOT_APPROVABLE_CODES for c in codes)
        request = outcome.command.request
        created = store_mod.now()
        record = {
            "request_id": response.request_id,
            "command_sha256": command_hash(request.tool, request.action, outcome.command.normalized_target,
                                           list(request.parameters)),
            "reason_codes": codes,
            "profile_id": response.profile_id,
            "policy_sha256": response.policy_sha256,
            "policy_version": response.policy_version,
            "requested_by": request.requested_by,
            "created_at": created,
            "expires_at": created + _window(),
            "approvable": approvable,
            "status": "open",
        }
        store = _store()
        store.create(record)
        try:
            store.audit("warning_created", request.requested_by, "ok", request_id=response.request_id,
                        command_sha256=record["command_sha256"], reason_codes=codes,
                        profile_id=response.profile_id, policy_sha256=response.policy_sha256,
                        approvable=approvable)
        except ApprovalStoreError:
            store.discard(response.request_id)          # no audit line = no way to approve it
            raise
        try:
            store.cleanup()
        except Exception:
            pass
        return response.model_copy(update={"approvable": approvable})
    except Exception:
        return response.model_copy(update={"approvable": False})


# ---------------------------------------------------------------- the approve route

def _error(status: int, code: str, detail: str, request_id: str | None = None, extra: dict | None = None):
    body = ErrorResponse(error=code, detail=detail, request_id=request_id).model_dump(mode="json")
    body.update(extra or {})
    return status, body


def _refuse(store: ApprovalStore, actor: str, request_id: str | None, code: str, **fields: Any) -> None:
    try:
        store.audit("approval_refused", actor, code, request_id=request_id, **fields)
    except Exception:
        pass            # a refusal grants nothing, so an audit problem does not matter here


def _parse(raw: bytes) -> dict | None:
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or set(data) != {"request_id", "command", "approved_by", "acknowledged_reason_codes"}:
        return None
    command, ack = data["command"], data["acknowledged_reason_codes"]
    if not isinstance(data["request_id"], str) or not _REQ_ID.fullmatch(data["request_id"]):
        return None
    if not isinstance(data["approved_by"], str) or not _APPROVER.fullmatch(data["approved_by"]):
        return None
    if not isinstance(command, dict) or set(command) != {"tool", "action", "target", "parameters"}:
        return None
    if not isinstance(ack, list) or len(ack) > MAX_ACK_CODES or not all(isinstance(c, str) for c in ack):
        return None
    return data


def _approve(raw: bytes) -> tuple[int, dict]:
    data = _parse(raw)
    if data is None:
        return _error(400, "invalid_request", "Permintaan persetujuan tidak valid.")
    request_id, approver = data["request_id"], data["approved_by"]
    store = _store()
    try:
        record = store.get(request_id)
        if record is None:
            _refuse(store, approver, request_id, "not_found")
            return _error(404, "not_found", "Permintaan WARNING tidak ditemukan.", request_id)

        current = store_mod.now()
        if record["status"] == "approved":
            _refuse(store, approver, request_id, "already_approved")
            return _error(409, "already_approved", "Permintaan ini sudah disetujui.", request_id)
        if record["status"] == "expired" or current >= int(record["expires_at"]):
            if record["status"] == "open":
                try:
                    store.transition(request_id, "open", "expired")
                    store.audit("approval_expired", approver, "expired", request_id=request_id,
                                command_sha256=record["command_sha256"])
                except Exception:
                    pass
            _refuse(store, approver, request_id, "expired")
            return _error(410, "expired", "Jendela persetujuan sudah lewat; validasi ulang diperlukan.", request_id)

        require_same = bool(getattr(get_settings(), "approval_require_same_requester", True))
        if require_same and approver != record["requested_by"]:
            _refuse(store, approver, request_id, "approver_mismatch")
            return _error(409, "approver_mismatch", "Penyetuju harus sama dengan pemohon.", request_id)

        # Re-evaluate the SAME command against the policy that is active NOW.
        command = data["command"]
        evaluation = {"request_id": request_id, "tool": command["tool"], "action": command["action"],
                      "target": command["target"], "parameters": command["parameters"],
                      "requested_by": record["requested_by"]}
        outcome = routes._evaluate(evaluation)
        response = outcome.response
        if outcome.command is None:
            _refuse(store, approver, request_id, "now_denied")
            return _error(403, "now_denied", "Command kini ditolak.", request_id)
        request = outcome.command.request
        new_hash = command_hash(request.tool, request.action, outcome.command.normalized_target,
                                list(request.parameters))
        if new_hash != record["command_sha256"]:
            _refuse(store, approver, request_id, "command_mismatch", command_sha256=new_hash)
            return _error(409, "command_mismatch", "Command berbeda dari yang diputuskan WARNING.", request_id)
        if response.decision == Decision.DENY:
            _refuse(store, approver, request_id, "now_denied", command_sha256=new_hash)
            return _error(403, "now_denied", "Command kini ditolak.", request_id)
        if response.decision != Decision.WARNING:
            _refuse(store, approver, request_id, "not_warning", command_sha256=new_hash)
            return _error(409, "not_warning", "Command bukan lagi WARNING; validasi ulang.", request_id)

        codes = _reason_codes(response)
        if not record.get("approvable", False) or any(c in NOT_APPROVABLE_CODES for c in codes):
            _refuse(store, approver, request_id, "not_approvable", command_sha256=new_hash)
            return _error(403, "not_approvable", "WARNING ini tidak dapat disetujui manusia.", request_id)
        if sorted(codes) != sorted(record["reason_codes"]) or sorted(set(data["acknowledged_reason_codes"])) \
                != sorted(set(codes)):
            _refuse(store, approver, request_id, "reasons_changed", command_sha256=new_hash, reason_codes=codes)
            return _error(409, "reasons_changed", "Alasan WARNING berubah; tinjau alasan terbaru.", request_id,
                          {"reason_details": [d.model_dump(mode="json") for d in response.reason_details]})

        policy_changed = (record["profile_id"], record["policy_sha256"]) != (response.profile_id,
                                                                             response.policy_sha256)
        try:
            token = create_approval_authorization(
                approval_of=request_id, approved_by=approver, tool=request.tool, action=request.action,
                target=outcome.command.normalized_target, parameters=list(request.parameters),
                policy_version=response.policy_version, profile_id=response.profile_id,
                policy_sha256=response.policy_sha256)
        except SigningError:
            _refuse(store, approver, request_id, "signing_failed", command_sha256=new_hash)
            return _error(503, "signing_failed", "Otorisasi tidak dapat dibuat.", request_id)

        # Single use: only ONE caller wins the open -> approved transition; the token leaves only after it.
        try:
            store.transition(request_id, "open", "approved", approved_by=approver, approved_at=current)
        except ApprovalStoreError as exc:
            if str(exc) == "conflict":
                _refuse(store, approver, request_id, "already_approved")
                return _error(409, "already_approved", "Permintaan ini sudah disetujui.", request_id)
            raise
        store.audit("approval_granted", approver, "ok", request_id=request_id, command_sha256=new_hash,
                    profile_id=response.profile_id, policy_sha256=response.policy_sha256,
                    policy_changed=policy_changed)
        return 200, {
            "approved": True,
            "request_id": request_id,
            "approval_of": request_id,
            "kind": "approval",
            "approved_by": approver,
            "expires_at": token.expires_at,
            "policy_version": response.policy_version,
            "profile_id": response.profile_id,
            "policy_sha256": response.policy_sha256,
            "policy_changed": policy_changed,
            "authorization": token.model_dump(exclude_none=True),
        }
    except ApprovalStoreError:
        log.warning("approval store problem; no approval issued")
        return _error(503, "approval_unavailable", "Penyimpanan persetujuan tidak tersedia.", request_id)
    except Exception:
        log.warning("unexpected approval error; no approval issued")
        return _error(500, "internal_error", "Terjadi kesalahan internal.", request_id)


@router.post("/api/v1/approve")
async def approve(request: Request) -> JSONResponse:
    if not is_approval_authenticated(request.headers.get("authorization")):
        status, body = _error(401, "unauthorized", "Autentikasi diperlukan atau tidak valid.")
        return JSONResponse(status_code=status, content=body, headers={**NO_STORE, "WWW-Authenticate": "Bearer"})
    try:
        raw = await read_limited_body(request)
    except BodyTooLarge:
        status, body = _error(413, "payload_too_large", "Ukuran request melebihi batas.")
        return JSONResponse(status_code=status, content=body, headers=NO_STORE)
    except Exception:
        status, body = _error(400, "bad_request", "Request tidak dapat dibaca.")
        return JSONResponse(status_code=status, content=body, headers=NO_STORE)
    try:
        status, body = await run_in_threadpool(_approve, raw)
    except Exception:
        status, body = _error(500, "internal_error", "Terjadi kesalahan internal.")
    return JSONResponse(status_code=status, content=body, headers=NO_STORE)
