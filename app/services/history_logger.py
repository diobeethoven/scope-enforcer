"""
History Logger.

Tanggung jawab: mencatat setiap keputusan ke file JSON Lines, dan mencabut
izin eksekusi jika pencatatan gagal.

- Record dibangun dari whitelist field (tanpa secret/autentikasi).
- Input mentah dari request cacat tidak dicatat.
- Append-only: O_APPEND + flock + fsync, satu record per baris.
- Symlink ditolak (O_NOFOLLOW); file baru berizin 0640.
- Fail-closed: pencatatan gagal -> response diubah menjadi DENY.
- log_outcome tidak pernah melempar exception.
"""

import fcntl
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core import log_chain
from app.core.config import get_settings
from app.schemas.response_schema import (
    Decision,
    RiskLevel,
    ValidationFlags,
    ValidationResponse,
    make_detail,
)
from app.services.decision_engine import DecisionOutcome

MAX_FIELD_LENGTH = 256
MAX_PARAMETERS_LOGGED = 50
MAX_REASONS_LOGGED = 30
MAX_REASON_LENGTH = 512
FILE_MODE = 0o640

UNKNOWN = "UNKNOWN"
LOG_FAILURE_REASON = "history: pencatatan gagal; permintaan ditolak (fail-closed)."


class HistoryLogError(Exception):
    """Pencatatan history gagal."""


def _clip(value: Any, limit: int = MAX_FIELD_LENGTH) -> str | None:
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    return text[:limit]


def build_record(outcome: DecisionOutcome, now: datetime | None = None) -> dict[str, Any]:
    """Membangun record dari whitelist field. Tidak menyalin objek mentah."""
    response = outcome.response
    request = outcome.command.request if outcome.command is not None else None
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    parameters = None
    if request is not None:
        parameters = [_clip(p) for p in list(request.parameters)[:MAX_PARAMETERS_LOGGED]]

    factors: list[dict[str, str | None]] = []
    if outcome.risk is not None:
        factors = [
            {"rule_id": _clip(f.rule_id, 64), "level": f.level.value}
            for f in outcome.risk.factors
        ]

    return {
        "timestamp": moment.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "request_id": _clip(response.request_id, 64),
        "requested_by": _clip(request.requested_by, 64) if request else None,
        "tool": _clip(request.tool, 32) if request else None,
        "action": _clip(request.action, 64) if request else None,
        "target": _clip(request.target) if request else None,
        "parameters": parameters,
        "risk_level": response.risk_level.value,
        "decision": response.decision.value,
        "execution_allowed": response.execution_allowed,
        "validation": response.validation.model_dump(),
        "reasons": [
            _clip(r, MAX_REASON_LENGTH) for r in response.reasons[:MAX_REASONS_LOGGED]
        ],
        "risk_factors": factors,
        # Codes only (closed list); no messages. Empty on ALLOW.
        "reason_codes": [_clip(d.code, 64) for d in response.reason_details[:MAX_REASONS_LOGGED]],
        "policy_version": _clip(response.policy_version, 32),
        "profile_id": _clip(response.profile_id, 32),
        "policy_sha256": _clip(response.policy_sha256, 64),
    }


def append_record(record: dict[str, Any], path: Path | str, chain_key: str | None = None) -> None:
    """Menambahkan satu record sebagai satu baris. Gagal -> HistoryLogError."""
    try:
        flags = (os.O_RDWR if chain_key else os.O_WRONLY) | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(path, flags, FILE_MODE)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if chain_key:  # di dalam kunci: dua penulis tidak boleh memakai prev_hash yang sama
                record = {**record, "prev_hash": log_chain.last_hash(fd)}
                record["hash"] = log_chain.record_hash(record, chain_key)
            line = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("penulisan history tidak lengkap")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)  # menutup fd juga melepas kunci
    except Exception as exc:
        raise HistoryLogError("pencatatan history gagal") from exc


def _denied_copy(response: Any, extra_reason: str) -> ValidationResponse:
    """Salinan response yang dipaksa DENY (untuk kegagalan pencatatan)."""
    if isinstance(response, ValidationResponse):
        reasons = list(response.reasons)[: MAX_REASONS_LOGGED - 1] + [extra_reason]
        return ValidationResponse(
            request_id=response.request_id,
            decision=Decision.DENY,
            risk_level=RiskLevel.HIGH,
            execution_allowed=False,
            reasons=reasons,
            reason_details=list(response.reason_details)[: MAX_REASONS_LOGGED - 1]
            + [make_detail("HISTORY_LOG_FAILED")],
            checks=list(response.checks),
            validation=response.validation,
            policy_version=response.policy_version,
            profile_id=response.profile_id,
            policy_sha256=response.policy_sha256,
        )
    return ValidationResponse(
        request_id=UNKNOWN,
        decision=Decision.DENY,
        risk_level=RiskLevel.HIGH,
        execution_allowed=False,
        reasons=[extra_reason],
        reason_details=[make_detail("HISTORY_LOG_FAILED")],
        validation=ValidationFlags(
            command_valid=False,
            target_valid=False,
            tool_valid=False,
            parameters_valid=False,
        ),
        policy_version=UNKNOWN,
    )


def log_outcome(outcome: Any, path: Path | str | None = None) -> ValidationResponse:
    """
    Mencatat keputusan lalu mengembalikan response final.
    Pencatatan gagal -> DENY. Tidak pernah melempar exception.
    """
    try:
        if not isinstance(outcome, DecisionOutcome):
            return _denied_copy(None, LOG_FAILURE_REASON)
        settings = get_settings()
        target_path = path if path is not None else settings.history_log_path
        chain_key = None
        if getattr(settings, "history_hash_chain", False):
            chain_key = settings.signing_secret.get_secret_value()
        append_record(build_record(outcome), target_path, chain_key)
        return outcome.response
    except Exception:
        return _denied_copy(getattr(outcome, "response", None), LOG_FAILURE_REASON)
