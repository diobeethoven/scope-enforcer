"""
Decision Engine.

Tanggung jawab: menggabungkan hasil Command Parser, Target Validator, Tool
Validator, Parameter Validator, dan Risk Assessment menjadi SATU
ValidationResponse (ALLOW / WARNING / DENY).

Aturan:
- Keputusan akhir = yang paling ketat dari hasil validator dan risk_policy.
- WARNING tidak pernah mengizinkan eksekusi (execution_allowed hanya True
  pada ALLOW).
- Fail-closed: error apa pun, hasil hilang/bertipe salah, atau kebijakan
  tidak dapat dimuat -> DENY (risiko HIGH).
- Tanpa state: input dan kebijakan yang sama menghasilkan keputusan yang sama, kecuali bila
  kebijakan memakai masa berlaku (waktu) atau resolves_to (DNS).
- Alasan bersifat statis dan tidak memuat nilai input pengguna.
"""

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from app.core.policy import ScopePolicy, get_policy
from app.schemas.command_schema import REQUEST_ID_PATTERN
from app.schemas.response_schema import (
    Decision,
    RiskLevel,
    ValidationFlags,
    ValidationResponse,
    make_detail,
)
from app.services.command_parser import ParsedCommand, ParseResult, parse_command
from app.services.parameter_validator import ParameterValidationResult, validate_parameters
from app.services.reason_builder import build_reason_fields
from app.services.risk_assessment import RiskAssessmentResult, assess_risk
from app.services.target_validator import TargetValidationResult, validate_target
from app.services.tool_validator import ToolValidationResult, validate_tool

UNKNOWN_REQUEST_ID = "UNKNOWN"
UNKNOWN_POLICY_VERSION = "UNKNOWN"
MAX_REASONS = 30

FAIL_CLOSED_REASON = "Pemeriksaan tidak dapat diselesaikan; permintaan ditolak (fail-closed)."
CANNOT_PROCESS = "Command tidak dapat diproses."
CANNOT_VERIFY_TARGET = "target: tidak dapat diverifikasi terhadap scope."
CANNOT_VERIFY_TOOL = "tool: tidak dapat diverifikasi terhadap kebijakan."
CANNOT_VERIFY_PARAMS = "parameters: tidak dapat diverifikasi terhadap kebijakan."
RISK_HIGH_REASON = "risk: tingkat risiko HIGH melanggar batas keamanan; ditolak."
RISK_MEDIUM_REASON = "risk: tingkat risiko MEDIUM memerlukan persetujuan manusia."
RISK_POLICY_REASON = "risk: kebijakan tidak mengizinkan eksekusi otomatis untuk tingkat LOW."
NOT_ELIGIBLE_REASON = "Permintaan tidak memenuhi syarat izin otomatis."
ENGAGEMENT_REASON = "engagement: di luar masa berlaku; ditolak."

_REQUEST_ID_RE = re.compile(REQUEST_ID_PATTERN)
_DECISION_RANK = {Decision.ALLOW: 0, Decision.WARNING: 1, Decision.DENY: 2}
_RISK_RANK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}
_MIN_RISK = {
    Decision.ALLOW: RiskLevel.LOW,
    Decision.WARNING: RiskLevel.MEDIUM,
    Decision.DENY: RiskLevel.HIGH,
}


@dataclass(frozen=True)
class DecisionOutcome:
    """Response final + bahan untuk History Logger."""

    response: ValidationResponse
    command: ParsedCommand | None
    risk: RiskAssessmentResult | None


def _clean_request_id(value: Any) -> str:
    if isinstance(value, str) and _REQUEST_ID_RE.fullmatch(value):
        return value
    return UNKNOWN_REQUEST_ID


def _safe_request_id(data: Any) -> str:
    if isinstance(data, dict):
        return _clean_request_id(data.get("request_id"))
    return UNKNOWN_REQUEST_ID


def _stricter(a: Decision, b: Decision) -> Decision:
    return a if _DECISION_RANK[a] >= _DECISION_RANK[b] else b


def _higher(a: RiskLevel, b: RiskLevel) -> RiskLevel:
    return a if _RISK_RANK[a] >= _RISK_RANK[b] else b


def _reasons_of(result: Any) -> tuple[str, ...]:
    reasons = getattr(result, "reasons", ())
    if isinstance(reasons, (tuple, list)) and all(isinstance(r, str) for r in reasons):
        return tuple(reasons)
    return ()


def _fail_closed_response(
    request_id: str = UNKNOWN_REQUEST_ID,
    policy_version: str = UNKNOWN_POLICY_VERSION,
) -> ValidationResponse:
    return ValidationResponse(
        request_id=request_id,
        decision=Decision.DENY,
        risk_level=RiskLevel.HIGH,
        execution_allowed=False,
        reasons=[FAIL_CLOSED_REASON],
        reason_details=[make_detail("DECISION_FAIL_CLOSED")],
        validation=ValidationFlags(
            command_valid=False,
            target_valid=False,
            tool_valid=False,
            parameters_valid=False,
        ),
        policy_version=policy_version,
    )


POLICY_UNAVAILABLE_REASON = "policy_unavailable: kebijakan aktif tidak tersedia; semua permintaan ditolak (fail-closed)."


def policy_unavailable_outcome(data: Any) -> "DecisionOutcome":
    """The active policy cannot be used: DENY everything, with a clear reason."""
    response = ValidationResponse(
        request_id=_safe_request_id(data),
        decision=Decision.DENY,
        risk_level=RiskLevel.HIGH,
        execution_allowed=False,
        reasons=[POLICY_UNAVAILABLE_REASON],
        reason_details=[make_detail("POLICY_UNAVAILABLE")],
        validation=ValidationFlags(command_valid=False, target_valid=False, tool_valid=False,
                                   parameters_valid=False),
        policy_version=UNKNOWN_POLICY_VERSION,
    )
    return DecisionOutcome(response, None, None)


def _decide(
    parse: Any,
    target: Any,
    tool: Any,
    params: Any,
    risk: Any,
    policy: Any,
    request_id: str,
) -> ValidationResponse:
    if not (
        isinstance(parse, ParseResult)
        and isinstance(risk, RiskAssessmentResult)
        and isinstance(policy, ScopePolicy)
    ):
        return _fail_closed_response(request_id)

    reasons: list[str] = []

    def add(items) -> None:
        for item in items:
            if item not in reasons and len(reasons) < MAX_REASONS:
                reasons.append(item)

    decision = Decision.ALLOW
    target_valid = tool_valid = parameters_valid = False
    command_valid = bool(parse.valid) and isinstance(parse.command, ParsedCommand)

    if not command_valid:
        # Aturan 1: struktur tidak valid.
        decision = Decision.DENY
        add(_reasons_of(parse) or (CANNOT_PROCESS,))
    else:
        request_id = _clean_request_id(parse.command.request.request_id)

        # Aturan 2: target.
        if isinstance(target, TargetValidationResult) and target.valid:
            target_valid = True
        else:
            decision = Decision.DENY
            add(_reasons_of(target) or (CANNOT_VERIFY_TARGET,))

        # Aturan 3: tool / action / tipe target.
        if isinstance(tool, ToolValidationResult) and tool.valid:
            tool_valid = True
            # Aturan 4 dan 5: parameter (DENY / WARNING).
            if isinstance(params, ParameterValidationResult):
                parameters_valid = params.decision != Decision.DENY
                decision = _stricter(decision, params.decision)
                add(params.reasons)
            else:
                decision = Decision.DENY
                add((CANNOT_VERIFY_PARAMS,))
        else:
            decision = Decision.DENY
            add(_reasons_of(tool) or (CANNOT_VERIFY_TOOL,))

    # Risiko tidak boleh lebih rendah dari yang diisyaratkan validator.
    final_risk = _higher(risk.level, _MIN_RISK[decision])

    # Aturan 6 dan 7: pemetaan risk_policy (paling ketat yang menang).
    mapped = policy.risk_policy.get(final_risk, Decision.DENY)
    decision = _stricter(decision, mapped)
    if final_risk == RiskLevel.HIGH:
        decision = Decision.DENY

    # Aturan 8: ALLOW hanya jika semuanya lolos dan risiko LOW.
    flags_ok = command_valid and target_valid and tool_valid and parameters_valid
    if decision == Decision.ALLOW and not (flags_ok and final_risk == RiskLevel.LOW):
        decision = Decision.DENY

    if decision != Decision.ALLOW:
        if final_risk == RiskLevel.HIGH:
            add((RISK_HIGH_REASON,))
        elif final_risk == RiskLevel.MEDIUM:
            add((RISK_MEDIUM_REASON,))
        elif mapped != Decision.ALLOW:
            add((RISK_POLICY_REASON,))
        if not reasons:
            add((NOT_ELIGIBLE_REASON,))

    reason_details, checks = build_reason_fields(
        parse, target, tool, params, command_valid, final_risk, decision, mapped
    )

    return ValidationResponse(
        request_id=request_id,
        decision=decision,
        risk_level=final_risk,
        execution_allowed=decision == Decision.ALLOW,
        reasons=reasons,
        reason_details=reason_details,
        checks=checks,
        validation=ValidationFlags(
            command_valid=command_valid,
            target_valid=target_valid,
            tool_valid=tool_valid,
            parameters_valid=parameters_valid,
        ),
        policy_version=policy.policy_version,
    )


def decide(
    parse: Any,
    target: Any,
    tool: Any,
    params: Any,
    risk: Any,
    policy: Any,
    request_id: str = UNKNOWN_REQUEST_ID,
) -> ValidationResponse:
    """Penggabung hasil. Fail-closed: tidak pernah melempar exception."""
    request_id = _clean_request_id(request_id)
    try:
        return _decide(parse, target, tool, params, risk, policy, request_id)
    except Exception:
        return _fail_closed_response(request_id)


def tighten(response: ValidationResponse, decision: Decision, code: str, reason: str) -> ValidationResponse:
    """Salinan response yang diperketat ke `decision` (WARNING/DENY). Tidak pernah melonggarkan."""
    decision = _stricter(response.decision, decision)
    risk = _higher(response.risk_level, _MIN_RISK[decision])
    reasons = response.reasons if reason in response.reasons else response.reasons[:MAX_REASONS - 1] + [reason]
    details = list(response.reason_details[:MAX_REASONS - 1])
    if all(item.code != code for item in details):
        details.append(make_detail(code))
    return ValidationResponse(
        request_id=response.request_id,
        decision=decision,
        risk_level=risk,
        execution_allowed=False,
        reasons=list(reasons),
        reason_details=details,
        checks=[check for check in response.checks if check.code != "RISK_LOW"],
        validation=response.validation,
        policy_version=response.policy_version,
        profile_id=response.profile_id,
        policy_sha256=response.policy_sha256,
    )


def engagement_active(policy: ScopePolicy, now: datetime | None = None) -> bool:
    moment = now or datetime.now(timezone.utc)
    if policy.valid_from is not None and moment < policy.valid_from:
        return False
    return policy.valid_until is None or moment < policy.valid_until


def evaluate(data: Any, policy: ScopePolicy | None = None) -> DecisionOutcome:
    """
    Alur lengkap: parser -> target -> tool -> parameter -> risk -> keputusan.
    Fail-closed: tidak pernah melempar exception.
    """
    request_id = _safe_request_id(data)
    try:
        if policy is None:
            policy = get_policy()

        parse = parse_command(data, policy.global_rules)
        command = parse.command if parse.valid else None

        target = tool = params = None
        if command is not None:
            target = validate_target(command, policy)
            tool = validate_tool(command, policy)
            if tool.valid:
                params = validate_parameters(command, tool.profile)

        risk = assess_risk(parse, target, tool, params, policy)
        response = decide(parse, target, tool, params, risk, policy, request_id)
        if not engagement_active(policy):
            response = tighten(response, Decision.DENY, "ENGAGEMENT_NOT_ACTIVE", ENGAGEMENT_REASON)
        return DecisionOutcome(response, command, risk)
    except Exception:
        return DecisionOutcome(_fail_closed_response(request_id), None, None)
