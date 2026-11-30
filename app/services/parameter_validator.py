"""
Parameter Validator.

Tanggung jawab: memeriksa array parameters berdasarkan STRUKTUR argumen
menurut profile dari Tool Validator, lalu menghasilkan ALLOW / WARNING /
DENY beserta kontribusi risiko.

- Opsi dan nilainya diperiksa sebagai satu kesatuan (-p + 80,443).
- Opsi tidak dikenal, duplikat, nilai hilang, argumen posisional, dan opsi
  wajib yang hilang -> DENY.
- Hanya bentuk terpisah yang dikenali ("-T","3"), bukan "-T3".
- Opsi diawali "-" atau "+" (dig +short). Tool bersubcommand: parameters[0].
- Opsi takes_target (mis. dnsrecon -d) wajib elemen terakhir.
- Fail-closed: tidak pernah melempar exception.
- Alasan tidak memuat nilai input pengguna.
"""

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

from app.core.policy import ObjectRule, OptionRule, ProfileRule
from app.schemas.response_schema import Decision, RiskLevel
from app.services.command_parser import ParsedCommand

MAX_REASONS = 20
MAX_PORT = 65535
_PORT_NUMBER = re.compile(r"[0-9]{1,5}")
# Nilai teks bebas: tanpa "/" (tidak ada path/URL), tanpa ".." berurutan.
_TEXT_VALUE = re.compile(r"[A-Za-z0-9._:,=@%+\-]{1,128}")
_INT_VALUE = re.compile(r"[0-9]{1,9}")
_DECIMAL_VALUE = re.compile(r"[0-9]{1,6}(\.[0-9]{1,6})?")
OPTION_PREFIXES = ("-", "+")

_DECISION_RANK = {Decision.ALLOW: 0, Decision.WARNING: 1, Decision.DENY: 2}
_RISK_RANK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}
_MIN_RISK = {
    Decision.ALLOW: RiskLevel.LOW,
    Decision.WARNING: RiskLevel.MEDIUM,
    Decision.DENY: RiskLevel.HIGH,
}

CANNOT_VERIFY = "parameters: tidak dapat diverifikasi terhadap kebijakan."


@dataclass(frozen=True)
class ParameterValidationResult:
    decision: Decision
    risk_level: RiskLevel
    reasons: tuple[str, ...] = ()
    # Pasangan (opsi, nilai-atau-None) hasil parsing. Kosong jika DENY.
    options: tuple[tuple[str, str | None], ...] = ()
    max_duration_seconds: int | None = None
    # Structured findings (code, severity) for reason_details. Metadata only.
    findings: tuple[tuple[str, str], ...] = ()

    @property
    def valid(self) -> bool:
        """False hanya jika DENY. WARNING = sah, menunggu persetujuan manusia."""
        return self.decision != Decision.DENY


class _Accumulator:
    """Menggabungkan hasil: keputusan terketat, risiko tertinggi."""

    def __init__(self) -> None:
        self.decision = Decision.ALLOW
        self.risk = RiskLevel.LOW
        self.reasons: list[str] = []
        self.findings: list[tuple[str, str]] = []

    def add(
        self,
        decision: Decision,
        risk: RiskLevel,
        reason: str | None = None,
        code: str | None = None,
    ) -> None:
        if code is not None and decision != Decision.ALLOW:
            finding = (code, "violation" if decision == Decision.DENY else "warning")
            if finding not in self.findings:
                self.findings.append(finding)
        if _DECISION_RANK[decision] > _DECISION_RANK[self.decision]:
            self.decision = decision
        for level in (risk, _MIN_RISK[decision]):
            if _RISK_RANK[level] > _RISK_RANK[self.risk]:
                self.risk = level
        if reason and reason not in self.reasons and len(self.reasons) < MAX_REASONS:
            self.reasons.append(reason)


def _fail_closed() -> ParameterValidationResult:
    return ParameterValidationResult(
        Decision.DENY, RiskLevel.HIGH, (CANNOT_VERIFY,), (), None,
        (("PARAM_UNVERIFIABLE", "violation"),),
    )


def _count_ports(value: str) -> int | None:
    """Jumlah port unik, atau None jika formatnya tidak valid."""
    ports: set[int] = set()
    for item in value.split(","):
        if "-" in item:
            parts = item.split("-")
            if len(parts) != 2:
                return None
            low_text, high_text = parts
            if not (_PORT_NUMBER.fullmatch(low_text) and _PORT_NUMBER.fullmatch(high_text)):
                return None
            low, high = int(low_text), int(high_text)
            if not (1 <= low <= high <= MAX_PORT):
                return None
            ports.update(range(low, high + 1))
        else:
            if not _PORT_NUMBER.fullmatch(item):
                return None
            port = int(item)
            if not (1 <= port <= MAX_PORT):
                return None
            ports.add(port)
    return len(ports)


def _check_value(option: str, rule: OptionRule, value: str, acc: _Accumulator) -> None:
    if rule.value_type == "port_list":
        count = _count_ports(value)
        if count is None or rule.max_ports is None:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: daftar port tidak valid.", "PARAM_VALUE_INVALID")
        elif count <= rule.max_ports:
            acc.add(rule.decision, rule.risk)
        elif rule.warning_max_ports is not None and count <= rule.warning_max_ports:
            acc.add(
                Decision.WARNING,
                RiskLevel.MEDIUM,
                f"{option}: jumlah port ({count}) melebihi batas otomatis "
                f"({rule.max_ports}); perlu persetujuan manusia.",
                "PARAM_VALUE_NEEDS_REVIEW",
            )
        else:
            acc.add(
                Decision.DENY,
                RiskLevel.HIGH,
                f"{option}: jumlah port ({count}) melebihi batas yang diizinkan.",
                "PARAM_VALUE_OVER_LIMIT",
            )
    elif rule.value_type == "int_range":
        if not _INT_VALUE.fullmatch(value) or rule.allow_max is None:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: nilai angka tidak valid.", "PARAM_VALUE_INVALID")
        elif int(value) <= rule.allow_max:
            acc.add(rule.decision, rule.risk)
        elif rule.warning_max is not None and int(value) <= rule.warning_max:
            acc.add(
                Decision.WARNING,
                RiskLevel.MEDIUM,
                f"{option}: nilai melebihi batas otomatis; perlu persetujuan manusia.",
                "PARAM_VALUE_NEEDS_REVIEW",
            )
        else:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: nilai melebihi batas yang diizinkan.",
                    "PARAM_VALUE_OVER_LIMIT")
    elif rule.value_type == "text":
        if _TEXT_VALUE.fullmatch(value) and ".." not in value:
            acc.add(rule.decision, rule.risk)
        else:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: format nilai tidak diizinkan.", "PARAM_VALUE_INVALID")
    elif rule.value_type == "pattern":
        if rule.pattern is not None and re.fullmatch(rule.pattern, value):
            acc.add(rule.decision, rule.risk)
        else:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: format nilai tidak diizinkan.",
                    "PARAM_VALUE_INVALID")
    elif rule.value_type == "number_min":
        # Lower bound: smaller values are more aggressive. Non-numeric/negative = DENY.
        try:
            number = Decimal(value) if _DECIMAL_VALUE.fullmatch(value) else None
            allow, warn = Decimal(rule.allow_min or ""), Decimal(rule.warning_min or "")
        except InvalidOperation:
            number = None
        if number is None:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: nilai angka tidak valid.",
                    "PARAM_VALUE_INVALID")
        elif number >= allow:
            acc.add(rule.decision, rule.risk)
        elif number >= warn:
            acc.add(
                Decision.WARNING,
                RiskLevel.MEDIUM,
                f"{option}: nilai di bawah batas otomatis; perlu persetujuan manusia.",
                "PARAM_VALUE_NEEDS_REVIEW",
            )
        else:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: nilai di bawah batas yang diizinkan.",
                    "PARAM_VALUE_OVER_LIMIT")
    elif rule.value_type == "enum":
        if value in rule.allowed_values:
            acc.add(rule.decision, rule.risk)
        elif value in rule.warning_values:
            acc.add(
                Decision.WARNING,
                RiskLevel.MEDIUM,
                f"{option}: nilai memerlukan persetujuan manusia.",
                "PARAM_VALUE_NEEDS_REVIEW",
            )
        else:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: nilai tidak diizinkan.", "PARAM_VALUE_NOT_ALLOWED")
    else:
        acc.add(Decision.DENY, RiskLevel.HIGH, f"{option}: tipe nilai tidak dikenal.", "PARAM_UNVERIFIABLE")


def _expand_bundles(params: list[str], profile: ProfileRule) -> list[tuple[int, str]]:
    """(original index, token) pairs. With profile.bundled_flags, "-tuln" becomes
    -t -u -l -n ONLY if every character is a known arity-0 option; otherwise the
    token is kept as is and later rejected as an unknown option (whole token DENY)."""
    out: list[tuple[int, str]] = []
    for index, token in enumerate(params):
        if (
            profile.bundled_flags
            and token.startswith("-")
            and not token.startswith("--")
            and len(token) > 2
            and token not in profile.options
        ):
            flags = ["-" + ch for ch in token[1:]]
            if all(
                f in profile.options and profile.options[f].arity == 0
                and not profile.options[f].takes_target
                for f in flags
            ):
                out.extend((index, f) for f in flags)
                continue
        out.append((index, token))
    return out


def _check_positional(token: str, index: int, count: int, profile: ProfileRule, acc: _Accumulator) -> None:
    """Positional argument per explicit rule (the API target is not part of parameters)."""
    rule = profile.positional
    if rule is None or count > profile.max_positional:
        acc.add(Decision.DENY, RiskLevel.HIGH,
                f"parameters[{index}]: argumen posisional tidak diizinkan.",
                "PARAM_POSITIONAL_NOT_ALLOWED")
        return
    if token in rule.deny_values or not re.fullmatch(rule.pattern, token):
        acc.add(Decision.DENY, RiskLevel.HIGH,
                f"parameters[{index}]: argumen posisional tidak sesuai aturan.",
                "PARAM_POSITIONAL_INVALID")
        return
    acc.add(rule.decision, rule.risk,
            f"parameters[{index}]: argumen posisional memerlukan persetujuan manusia."
            if rule.decision == Decision.WARNING else None,
            "PARAM_POSITIONAL_NEEDS_REVIEW" if rule.decision == Decision.WARNING else None)


def _check_object(tokens: list[tuple[int, str]], start: int, profile: ProfileRule, acc: _Accumulator) -> None:
    """Generic object-verb construct. tokens[start] is the object."""
    index, name = tokens[start]
    canonical = profile.object_aliases.get(name, name if name in profile.objects else None)
    obj: ObjectRule | None = profile.objects.get(canonical) if canonical else None
    if obj is None:
        acc.add(Decision.DENY, RiskLevel.HIGH, f"parameters[{index}]: objek tidak dikenal.",
                "PARAM_OBJECT_UNKNOWN")
        return
    rest = tokens[start + 1:]
    verb_name = None
    consumed = 0
    if rest and not rest[0][1].startswith(("-", "+")) and (
        rest[0][1] in obj.verbs or rest[0][1] not in profile.object_args
    ):
        verb_name, consumed = rest[0][1], 1
    if verb_name is None:
        verb_name = obj.default_verb
    rule = None
    if verb_name is not None:
        rule = obj.verbs.get(verb_name) or obj.verbs.get("*")
    elif "*" in obj.verbs:
        rule = obj.verbs["*"]
    if rule is None:
        acc.add(Decision.DENY, RiskLevel.HIGH,
                f"parameters[{index}]: verb tidak dikenal atau wajib ada.", "PARAM_VERB_UNKNOWN")
        return
    if rule.decision == Decision.DENY:
        acc.add(Decision.DENY, RiskLevel.HIGH,
                f"parameters[{index}]: {rule.reason or 'verb dilarang oleh kebijakan.'}",
                "PARAM_VERB_FORBIDDEN")
        return
    acc.add(rule.decision, rule.risk,
            "parameters: objek atau verb memerlukan persetujuan manusia."
            if rule.decision == Decision.WARNING else None,
            "PARAM_VERB_NEEDS_REVIEW" if rule.decision == Decision.WARNING else None)
    # Object arguments: only the allowed names, each with its own value rule.
    args = rest[consumed:]
    i = 0
    while i < len(args):
        arg_index, arg = args[i]
        arg_rule = profile.object_args.get(arg)
        if arg_rule is None:
            acc.add(Decision.DENY, RiskLevel.HIGH,
                    f"parameters[{arg_index}]: argumen objek tidak diizinkan.", "PARAM_OBJECT_ARG_INVALID")
            i += 1
        elif arg_rule.arity == 0:
            i += 1
        elif i + 1 >= len(args) or not re.fullmatch(arg_rule.pattern or "", args[i + 1][1]):
            acc.add(Decision.DENY, RiskLevel.HIGH,
                    f"parameters[{arg_index}]: nilai argumen objek tidak valid.", "PARAM_OBJECT_ARG_INVALID")
            i += 2
        else:
            i += 2


def _validate(command: ParsedCommand, profile: ProfileRule) -> ParameterValidationResult:
    params = command.request.parameters
    acc = _Accumulator()
    seen: set[str] = set()
    parsed: list[tuple[str, str | None]] = []
    positional_count = 0
    object_seen = False

    i = 0
    if profile.subcommands:
        # Tool bersubcommand: parameters[0] wajib subcommand yang dikenal.
        first = params[0] if params else None
        sub = profile.subcommands.get(first) if first is not None else None
        if sub is None:
            acc.add(Decision.DENY, RiskLevel.HIGH, "parameters[0]: subcommand wajib dan harus dikenal.",
                    "PARAM_SUBCOMMAND_INVALID")
            i = len(params)
        elif sub.decision == Decision.DENY:
            acc.add(Decision.DENY, RiskLevel.HIGH,
                    f"parameters[0]: {sub.reason or 'subcommand dilarang oleh kebijakan.'}",
                    "PARAM_SUBCOMMAND_INVALID")
            i = len(params)
        else:
            acc.add(sub.decision, sub.risk,
                    "parameters[0]: subcommand memerlukan persetujuan manusia."
                    if sub.decision == Decision.WARNING else None,
                    "PARAM_SUBCOMMAND_NEEDS_REVIEW" if sub.decision == Decision.WARNING else None)
            i = 1

    toks = _expand_bundles(params, profile) if i == 0 else [(n, t) for n, t in enumerate(params)][i:]
    i = 0
    while i < len(toks):
        index, token = toks[i]

        # A "+..." token is a positional (not an option) only where the action has an
        # explicit positional rule that allows it (e.g. date +%F); dig +short is unchanged.
        plus_positional = (
            token.startswith("+") and profile.positional is not None and token not in profile.options
        )

        # Not an option -> object/verb construct or positional argument.
        if plus_positional or not token.startswith(OPTION_PREFIXES):
            if profile.objects:
                object_seen = True
                _check_object(toks, i, profile, acc)
                break
            if profile.positional is not None:
                positional_count += 1
                _check_positional(token, index, positional_count, profile, acc)
            elif profile.allow_positional_arguments:
                acc.add(
                    Decision.WARNING,
                    RiskLevel.MEDIUM,
                    f"parameters[{index}]: argumen posisional memerlukan persetujuan manusia.",
                    "PARAM_POSITIONAL_NEEDS_REVIEW",
                )
            else:
                acc.add(
                    Decision.DENY,
                    RiskLevel.HIGH,
                    f"parameters[{index}]: argumen posisional tidak diizinkan.",
                    "PARAM_POSITIONAL_NOT_ALLOWED",
                )
            i += 1
            continue

        rule = profile.options.get(token)
        if rule is None:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"parameters[{index}]: opsi tidak dikenal.",
                    "PARAM_OPTION_UNKNOWN")
            i += 1
            continue

        if token in seen:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{token}: opsi diberikan lebih dari sekali.",
                    "PARAM_OPTION_DUPLICATE")
        seen.add(token)

        if rule.decision == Decision.DENY:
            reason = rule.reason or "opsi dilarang oleh kebijakan."
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{token}: {reason}", "PARAM_OPTION_FORBIDDEN")
            i += 1
            continue

        static_reason = (
            f"{token}: opsi memerlukan persetujuan manusia."
            if rule.decision == Decision.WARNING
            else None
        )
        acc.add(rule.decision, rule.risk, static_reason,
                "PARAM_OPTION_NEEDS_REVIEW" if static_reason else None)

        if rule.arity == 0:
            if rule.takes_target and i != len(toks) - 1:
                acc.add(Decision.DENY, RiskLevel.HIGH,
                        f"{token}: harus menjadi parameter terakhir (nilainya adalah target).",
                        "PARAM_TARGET_NOT_LAST")
            parsed.append((token, None))
            i += 1
            continue

        # arity 1: nilai harus ada dan bukan opsi lain.
        if i + 1 >= len(toks) or toks[i + 1][1].startswith(OPTION_PREFIXES):
            acc.add(Decision.DENY, RiskLevel.HIGH, f"{token}: nilai opsi hilang.", "PARAM_VALUE_MISSING")
            i += 1
            continue

        value = toks[i + 1][1]
        _check_value(token, rule, value, acc)
        parsed.append((token, value))
        i += 2

    if profile.objects and not object_seen:
        acc.add(Decision.DENY, RiskLevel.HIGH, "parameters: objek wajib ada.", "PARAM_OBJECT_UNKNOWN")

    for name in profile.required_options:
        if name not in seen:
            acc.add(Decision.DENY, RiskLevel.HIGH, f"opsi wajib {name} tidak ada.", "PARAM_REQUIRED_MISSING")

    # At least one option of each group is required (e.g. ping needs -c or -w).
    for group in profile.required_any_of:
        if not any(name in seen for name in group):
            acc.add(Decision.DENY, RiskLevel.HIGH,
                    f"salah satu opsi dari {', '.join(group)} wajib ada.", "PARAM_REQUIRED_ANY_MISSING")

    # An option that is only safe together with a limiting option (e.g. free -s with -c).
    for companion in profile.companion_rules:
        if companion.option in seen and not any(name in seen for name in companion.any_of):
            denied = companion.decision == Decision.DENY
            acc.add(
                companion.decision,
                RiskLevel.HIGH if denied else companion.risk,
                f"{companion.option}: {companion.reason or 'perlu dibatasi opsi lain.'}",
                "PARAM_REQUIRED_ANY_MISSING" if denied else "PARAM_COMPANION_NEEDS_REVIEW",
            )

    options = () if acc.decision == Decision.DENY else tuple(parsed)
    return ParameterValidationResult(
        acc.decision,
        acc.risk,
        tuple(acc.reasons),
        options,
        profile.max_duration_seconds,
        tuple(acc.findings),
    )


def validate_parameters(
    command: ParsedCommand | None, profile: ProfileRule | None
) -> ParameterValidationResult:
    """Titik masuk publik. Fail-closed: tidak pernah melempar exception."""
    try:
        if not isinstance(command, ParsedCommand) or not isinstance(profile, ProfileRule):
            return _fail_closed()
        return _validate(command, profile)
    except Exception:
        return _fail_closed()
