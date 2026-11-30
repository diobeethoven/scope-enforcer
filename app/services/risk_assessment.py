"""
Risk Assessment.

Tanggung jawab: menggabungkan hasil Command Parser, Target Validator, Tool
Validator, dan Parameter Validator menjadi SATU tingkat risiko (LOW/MEDIUM/
HIGH) beserta faktor penjelasnya.

- Tidak ada skor arbitrer: tingkat akhir = nilai tertinggi dari semua faktor.
- Sumber risiko: kebijakan (base_risk action, risk per opsi), bukan tebakan.
- Hanya memberi tingkat risiko. Keputusan ALLOW/WARNING/DENY ada di
  Decision Engine.
- Fail-closed: tidak pernah melempar exception; tidak pasti -> HIGH.
- Penjelasan bersifat statis dan tidak memuat nilai input pengguna.
"""

from dataclasses import dataclass

from app.core.policy import ScopePolicy, get_policy
from app.schemas.response_schema import Decision, RiskLevel
from app.services.command_parser import ParseResult
from app.services.parameter_validator import ParameterValidationResult
from app.services.target_validator import TargetValidationResult
from app.services.tool_validator import ToolValidationResult

_RANK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}


@dataclass(frozen=True)
class RiskFactor:
    rule_id: str
    level: RiskLevel
    explanation: str


@dataclass(frozen=True)
class RiskAssessmentResult:
    level: RiskLevel
    factors: tuple[RiskFactor, ...]


def _highest(levels) -> RiskLevel:
    return max(levels, key=lambda lv: _RANK[lv], default=RiskLevel.HIGH)


def _result(factors: list[RiskFactor]) -> RiskAssessmentResult:
    level = _highest(f.level for f in factors)
    return RiskAssessmentResult(level, tuple(factors))


def _high(rule_id: str, explanation: str) -> RiskFactor:
    return RiskFactor(rule_id, RiskLevel.HIGH, explanation)


def _incomplete() -> RiskFactor:
    return _high("RISK-INCOMPLETE", "Hasil pemeriksaan sebelumnya tidak lengkap; risiko dianggap tinggi.")


def _fail_closed() -> RiskAssessmentResult:
    return _result([_high("RISK-INCOMPLETE", "Risiko tidak dapat dinilai; dianggap tinggi.")])


def _param_factor(params: ParameterValidationResult) -> RiskFactor:
    level = params.risk_level
    if params.decision == Decision.DENY:
        level = RiskLevel.HIGH
    elif params.decision == Decision.WARNING and _RANK[level] < _RANK[RiskLevel.MEDIUM]:
        level = RiskLevel.MEDIUM
    return RiskFactor(
        "RISK-PARAM",
        level,
        f"Risiko tertinggi dari parameter menurut aturan opsi pada kebijakan: {level.value}.",
    )


def _assess(
    parse: ParseResult,
    target: TargetValidationResult | None,
    tool: ToolValidationResult | None,
    params: ParameterValidationResult | None,
    policy: ScopePolicy | None,
) -> RiskAssessmentResult:
    if not isinstance(parse, ParseResult) or not parse.valid or parse.command is None:
        return _result([_high("RISK-PARSE", "Struktur command tidak valid atau tidak dapat diproses.")])

    factors: list[RiskFactor] = []

    # Target
    if not isinstance(target, TargetValidationResult):
        factors.append(_incomplete())
    elif not target.valid:
        factors.append(_high("RISK-TARGET", "Target berada di luar scope atau tidak dapat diverifikasi."))
    else:
        factors.append(RiskFactor("RISK-TARGET", RiskLevel.LOW, "Target berada di dalam scope yang diizinkan."))

    # Tool / action
    if not isinstance(tool, ToolValidationResult):
        factors.append(_incomplete())
    elif not tool.valid:
        factors.append(_high("RISK-TOOL", "Tool, action, atau tipe target tidak diizinkan oleh kebijakan."))
    else:
        factors.append(RiskFactor("RISK-TOOL", RiskLevel.LOW, "Tool dan action diizinkan oleh kebijakan."))

        if policy is None:
            policy = get_policy()
        request = parse.command.request
        tool_rule = policy.allowed_tools.get(request.tool)
        action_rule = tool_rule.actions.get(request.action) if tool_rule else None
        if action_rule is None:
            factors.append(_high("RISK-ACTION", "Aturan action tidak ditemukan pada kebijakan."))
        else:
            factors.append(RiskFactor(
                "RISK-ACTION",
                action_rule.base_risk,
                f"Risiko dasar action menurut kebijakan: {action_rule.base_risk.value}.",
            ))

        # Parameter: wajib ada jika tool valid.
        if isinstance(params, ParameterValidationResult):
            factors.append(_param_factor(params))
        else:
            factors.append(_incomplete())

    return _result(factors)


def assess_risk(
    parse: ParseResult | None,
    target: TargetValidationResult | None,
    tool: ToolValidationResult | None,
    params: ParameterValidationResult | None,
    policy: ScopePolicy | None = None,
) -> RiskAssessmentResult:
    """Titik masuk publik. Fail-closed: tidak pernah melempar exception."""
    try:
        return _assess(parse, target, tool, params, policy)
    except Exception:
        return _fail_closed()
