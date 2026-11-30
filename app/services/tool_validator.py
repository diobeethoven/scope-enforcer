"""
Tool Validator.

Tanggung jawab: memastikan kombinasi tool + action + tipe target diizinkan
oleh kebijakan administrator, lalu menentukan profile yang berlaku untuk
Parameter Validator.

- Allowlist hanya bersumber dari scope_rules.json (bukan dari LLM).
- Pencocokan nama persis, tanpa normalisasi diam-diam.
- Fail-closed: tidak pernah melempar exception; tidak pasti -> tidak valid.
- Alasan tidak memuat nilai input pengguna.
"""

from dataclasses import dataclass

from app.core.policy import ProfileRule, ScopePolicy, get_policy
from app.services.command_parser import ParsedCommand

TOOL_NOT_ALLOWED = "tool: tidak ada dalam allowlist."
ACTION_NOT_ALLOWED = "action: tidak diizinkan untuk tool ini."
TARGET_TYPE_NOT_ALLOWED = "target: tipe target tidak diizinkan untuk action ini."
CANNOT_VERIFY = "tool: tidak dapat diverifikasi terhadap kebijakan."
ALWAYS_DENIED = "tool: dilarang oleh kebijakan apa pun parameter, target, atau action-nya."
EXPLICITLY_DENIED = "tool: ditolak secara eksplisit oleh kebijakan."


@dataclass(frozen=True)
class ToolValidationResult:
    valid: bool
    profile_name: str | None = None
    profile: ProfileRule | None = None
    reasons: tuple[str, ...] = ()


def _deny(reason: str) -> ToolValidationResult:
    return ToolValidationResult(False, None, None, (reason,))


def _validate(command: ParsedCommand, policy: ScopePolicy) -> ToolValidationResult:
    request = command.request

    explicit = policy.explicit_deny_tools.get(request.tool)
    if explicit is not None:
        # Named in the policy with a reason (rm, sudo, curl, ...): never allowed.
        return ToolValidationResult(False, None, None, (EXPLICITLY_DENIED, explicit.reason))

    tool_rule = policy.allowed_tools.get(request.tool)
    if tool_rule is None:
        return _deny(TOOL_NOT_ALLOWED)

    if tool_rule.always_deny:
        # Whatever the flags, target or action. The policy reason (static text,
        # e.g. the ATT&CK technique) is kept for the audit trail.
        reasons = (ALWAYS_DENIED,) + ((tool_rule.always_deny_reason,) if tool_rule.always_deny_reason else ())
        return ToolValidationResult(False, None, None, reasons)

    action_rule = tool_rule.actions.get(request.action)
    if action_rule is None:
        return _deny(ACTION_NOT_ALLOWED)

    if command.target_type not in action_rule.target_types:
        return _deny(TARGET_TYPE_NOT_ALLOWED)

    profile = tool_rule.profiles.get(action_rule.profile)
    if profile is None:
        return _deny(CANNOT_VERIFY)

    return ToolValidationResult(True, action_rule.profile, profile, ())


def validate_tool(
    command: ParsedCommand | None, policy: ScopePolicy | None = None
) -> ToolValidationResult:
    """Titik masuk publik. Fail-closed: tidak pernah melempar exception."""
    try:
        if not isinstance(command, ParsedCommand):
            return _deny(CANNOT_VERIFY)
        if policy is None:
            policy = get_policy()
        return _validate(command, policy)
    except Exception:
        return _deny(CANNOT_VERIFY)
