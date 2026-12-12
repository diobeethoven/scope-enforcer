"""
Reason Builder.

Builds `reason_details` (violations / considerations) and `checks` (checks
that passed) ONLY from results the validators already computed. It makes no
decision: it never changes decision, risk, execution_allowed or the
authorization. Any failure here yields empty lists (never an exception, and
never a changed decision).
"""

from typing import Any

from app.schemas.response_schema import (
    CheckResult,
    Decision,
    ReasonDetail,
    RiskLevel,
    make_check,
    make_detail,
)
from app.services import target_validator, tool_validator
from app.services.command_parser import ParseResult
from app.services.parameter_validator import ParameterValidationResult
from app.services.target_validator import TargetValidationResult
from app.services.tool_validator import ToolValidationResult


def _build(
    parse: Any,
    target: Any,
    tool: Any,
    params: Any,
    command_valid: bool,
    final_risk: RiskLevel,
    decision: Decision,
    mapped: Decision,
) -> tuple[list[ReasonDetail], list[CheckResult]]:
    details: list[ReasonDetail] = []
    checks: list[CheckResult] = []

    def violation(code: str) -> None:
        if all(d.code != code for d in details):
            details.append(make_detail(code))

    def passed(code: str) -> None:
        checks.append(make_check(code))

    if not command_valid:
        codes = getattr(parse, "codes", ()) or ("REQUEST_INVALID",)
        for code in codes:
            violation(code)
    else:
        passed("REQUEST_VALID")

        # target
        if isinstance(target, TargetValidationResult) and target.valid:
            passed("TARGET_IN_SCOPE")
        elif isinstance(target, TargetValidationResult) and (
                {target_validator.OUT_OF_SCOPE, target_validator.TOOL_NOT_FOR_TARGET} & set(target.reasons)):
            violation("TARGET_OUT_OF_SCOPE")
        elif isinstance(target, TargetValidationResult) and target_validator.DNS_MISMATCH in target.reasons:
            violation("TARGET_DNS_MISMATCH")
        else:
            violation("TARGET_UNVERIFIABLE")

        # tool / action / target type
        if isinstance(tool, ToolValidationResult) and tool.valid:
            passed("TOOL_ALLOWED")
            passed("ACTION_ALLOWED")
            passed("TARGET_TYPE_ALLOWED")

            # parameters
            if isinstance(params, ParameterValidationResult):
                if params.decision == Decision.ALLOW:
                    passed("PARAMETERS_ALLOWED")
                for code, _severity in params.findings:
                    if _severity == "violation" and params.decision != Decision.DENY:
                        continue  # never report a violation without a DENY
                    if code in _KNOWN:
                        if all(d.code != code for d in details):
                            details.append(make_detail(code))
                if params.decision == Decision.DENY and not params.findings:
                    violation("PARAM_UNVERIFIABLE")
            else:
                violation("PARAM_UNVERIFIABLE")
        else:
            reasons = tool.reasons if isinstance(tool, ToolValidationResult) else ()
            if tool_validator.EXPLICITLY_DENIED in reasons:
                violation("TOOL_EXPLICITLY_DENIED")
            elif tool_validator.ALWAYS_DENIED in reasons:
                violation("TOOL_ALWAYS_DENIED")
            elif tool_validator.TOOL_NOT_ALLOWED in reasons:
                violation("TOOL_NOT_ALLOWED")
            elif tool_validator.ACTION_NOT_ALLOWED in reasons:
                passed("TOOL_ALLOWED")
                violation("ACTION_NOT_ALLOWED")
            elif tool_validator.TARGET_TYPE_NOT_ALLOWED in reasons:
                passed("TOOL_ALLOWED")
                passed("ACTION_ALLOWED")
                violation("TARGET_TYPE_NOT_ALLOWED")
            else:
                violation("TOOL_UNVERIFIABLE")

    if decision == Decision.ALLOW:
        passed("RISK_LOW")
        return [], checks

    if final_risk == RiskLevel.HIGH:
        violation("RISK_HIGH")
    elif final_risk == RiskLevel.MEDIUM:
        details.append(make_detail("RISK_MEDIUM"))
    elif mapped != Decision.ALLOW:
        violation("RISK_POLICY_BLOCKED")
    if not details:
        violation("NOT_ELIGIBLE")
    return details, checks


def _known_codes() -> frozenset[str]:
    from app.core.reason_codes import CODES

    return frozenset(c for c, i in CODES.items() if i.kind in ("violation", "warning"))


_KNOWN = _known_codes()


def build_reason_fields(
    parse: Any,
    target: Any,
    tool: Any,
    params: Any,
    command_valid: bool,
    final_risk: RiskLevel,
    decision: Decision,
    mapped: Decision,
) -> tuple[list[ReasonDetail], list[CheckResult]]:
    """Never raises. On failure returns ([], [])."""
    try:
        return _build(parse, target, tool, params, command_valid, final_risk, decision, mapped)
    except Exception:
        return [], []
