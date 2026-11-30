"""
Command Parser.

Tanggung jawab: memastikan data command BISA DIPROSES (struktur, tipe,
karakter, format target). Tidak memutuskan apakah target/tool/parameter
diizinkan; itu tugas validator lain.

- Tidak memakai shell parsing.
- Tidak pernah melempar exception: semua kegagalan -> ParseResult(valid=False).
- Pesan alasan tidak memuat nilai input pengguna.
"""

import ipaddress
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from app.core.policy import DOMAIN_PATTERN, LOCAL_TARGET, GlobalRules, get_policy
from app.schemas.command_schema import CommandRequest

MAX_LOC_LENGTH = 64
MAX_SCHEMA_REASONS = 10


@dataclass(frozen=True)
class ParsedCommand:
    request: CommandRequest
    target_type: str          # "ip" | "cidr" | "domain" | "local"
    normalized_target: str    # bentuk kanonik (domain huruf kecil, dst.)


@dataclass(frozen=True)
class ParseResult:
    valid: bool
    command: ParsedCommand | None = None
    reasons: tuple[str, ...] = ()
    codes: tuple[str, ...] = ()  # structured reason codes (metadata only)


def _schema_reasons(exc: ValidationError) -> tuple[str, ...]:
    reasons = []
    for err in exc.errors()[:MAX_SCHEMA_REASONS]:
        loc = ".".join(str(p) for p in err["loc"])[:MAX_LOC_LENGTH] or "body"
        reasons.append(f"{loc}: {err['msg']}")
    return tuple(reasons)


def _classify_target(target: str) -> tuple[str | None, str]:
    """Return (target_type, normalized) atau (None, alasan)."""
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=True)
        except ValueError:
            return None, "target: format CIDR tidak valid."
        if net.version != 4:
            return None, "target: hanya IPv4 yang didukung."
        return "cidr", str(net)

    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.version != 4:
            return None, "target: hanya IPv4 yang didukung."
        return "ip", str(ip)

    # Sentinel for local-host tools: exact lowercase "local" only, never a domain
    # (domains need a dot) and never a member of allowed_targets.
    if target == LOCAL_TARGET:
        return "local", LOCAL_TARGET

    candidate = target.lower()
    if DOMAIN_PATTERN.match(candidate):
        return "domain", candidate
    return None, "target: format tidak dikenali (harus IPv4, CIDR, atau domain)."


def _parse(data: Any, rules: GlobalRules) -> ParseResult:
    try:
        request = CommandRequest.model_validate(data)
    except ValidationError as exc:
        return ParseResult(False, None, _schema_reasons(exc), ("REQUEST_INVALID",))

    reasons: list[str] = []
    codes: list[str] = []

    def code(name: str) -> None:
        if name not in codes:
            codes.append(name)

    if len(request.parameters) > rules.max_parameters:
        reasons.append(f"parameters: melebihi batas {rules.max_parameters} item.")
        code("TOO_MANY_PARAMETERS")

    forbidden = set(rules.forbidden_characters)
    if any(ch in forbidden for ch in request.target):
        reasons.append("target: mengandung karakter terlarang.")
        code("FORBIDDEN_CHARACTERS")
    for index, item in enumerate(request.parameters):
        if any(ch in forbidden for ch in item):
            reasons.append(f"parameters[{index}]: mengandung karakter terlarang.")
            code("FORBIDDEN_CHARACTERS")

    target_type, normalized = _classify_target(request.target)
    if target_type is None:
        reasons.append(normalized)
        code("TARGET_FORMAT_INVALID")

    if reasons:
        return ParseResult(False, None, tuple(reasons), tuple(codes))

    return ParseResult(True, ParsedCommand(request, target_type, normalized), ())


def parse_command(data: Any, rules: GlobalRules | None = None) -> ParseResult:
    """Titik masuk publik. Fail-closed: tidak pernah melempar exception."""
    try:
        if rules is None:
            rules = get_policy().global_rules
        return _parse(data, rules)
    except Exception:
        return ParseResult(False, None, ("Command tidak dapat diproses.",), ("REQUEST_INVALID",))
