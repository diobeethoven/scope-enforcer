"""
Ceiling: the upper bound for every policy profile (owned by root, installed manually).

A profile is acceptable only if it is NOT looser than the ceiling anywhere. The check is
structural, on the compiled form of both: it never executes anything and never trusts text
fields (reason, source, description). A rule that is absent from the profile is stricter
(unknown flag/tool = DENY), so only what the profile ADDS or RELAXES is compared.

Layers: upload (rejected, nothing stored), activation, and every load of the active
profile (a file edited on disk that breaks the ceiling makes everything DENY).
"""

import ipaddress
import json
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.core.policy import (
    ObjectRule,
    OptionRule,
    ProfileRule,
    ScopePolicy,
    TargetRule,
)
from app.schemas.response_schema import Decision, RiskLevel

CEILING_VERSION = 1
MAX_CEILING_BYTES = 4 * 1024 * 1024
MAX_PATTERN_LENGTH = 200

# Tools that must never be allowed, whatever a profile says.
FORBIDDEN_TOOLS = ("rm", "mv", "cp", "chmod", "kill", "sudo", "bash", "sh", "curl", "wget", "tcpdump")

_DECISION = {Decision.ALLOW: 0, Decision.WARNING: 1, Decision.DENY: 2}
_RISK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}


class CeilingError(Exception):
    """The ceiling file is missing, unreadable or invalid (fail-closed: nothing is accepted)."""


class Ceiling(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ceiling_version: int
    description: str = Field(max_length=1000)
    policy: dict[str, Any]
    forbidden_tools: list[str]
    target_space: list[dict[str, Any]]
    allowed_patterns: list[str]

    def compiled(self) -> ScopePolicy:
        return ScopePolicy.model_validate(self.policy)


@dataclass(frozen=True)
class Violation:
    code: str
    path: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


def load_ceiling(path: Path) -> tuple[Ceiling, ScopePolicy]:
    try:
        if path.stat().st_size > MAX_CEILING_BYTES:
            raise CeilingError("ceiling terlalu besar")
        data = json.loads(path.read_text(encoding="utf-8"))
        ceiling = Ceiling.model_validate(data)
        if ceiling.ceiling_version != CEILING_VERSION:
            raise CeilingError("versi ceiling tidak dikenal")
        return ceiling, ceiling.compiled()
    except CeilingError:
        raise
    except Exception as exc:  # unreadable, bad JSON, bad shape: all the same for the caller
        raise CeilingError("ceiling tidak dapat dimuat") from exc


def build_ceiling(policy: ScopePolicy, patterns: list[str], target_space: list[dict[str, Any]],
                  description: str) -> dict[str, Any]:
    """Derive ceiling.json from a reviewed policy (the tested Standard 2)."""
    return {
        "ceiling_version": CEILING_VERSION,
        "description": description,
        "policy": json.loads(policy.model_dump_json()),
        "forbidden_tools": list(FORBIDDEN_TOOLS),
        "target_space": target_space,
        "allowed_patterns": sorted(set(patterns)),
    }


# ---------- raw (pre-compile) checks ----------

def check_patterns(patterns: list[str], ceiling: Ceiling) -> list[Violation]:
    """Regexes of an uploaded file must be EXACT copies of ceiling patterns (ReDoS defence);
    this runs on the raw document, before any regex is compiled."""
    allowed = set(ceiling.allowed_patterns)
    out: list[Violation] = []
    for pattern in patterns:
        if len(pattern) > MAX_PATTERN_LENGTH:
            out.append(Violation("PATTERN_TOO_LONG", "pattern", "pola terlalu panjang"))
        elif pattern not in allowed:
            out.append(Violation("PATTERN_NOT_ALLOWED", "pattern",
                                 "pola tidak ada di daftar pola yang diizinkan ceiling"))
    return out[:20]


# ---------- structural comparison ----------

def _stricter_or_equal(profile: Decision, ceiling: Decision) -> bool:
    return _DECISION[profile] >= _DECISION[ceiling]


def _option(path: str, p: OptionRule, c: OptionRule) -> list[Violation]:
    if p.decision == Decision.DENY:
        return []
    if c.decision == Decision.DENY:
        return [Violation("FLAG_FORBIDDEN", path, "flag dilarang oleh ceiling")]
    out: list[Violation] = []

    def bad(code: str, message: str) -> None:
        out.append(Violation(code, path, message))

    if not _stricter_or_equal(p.decision, c.decision):
        bad("FLAG_LOOSER", "keputusan flag lebih longgar dari ceiling")
    if _RISK[p.risk] < _RISK[c.risk]:
        bad("FLAG_RISK_LOWER", "risiko flag lebih rendah dari ceiling")
    if (p.arity, p.takes_target, p.value_type) != (c.arity, c.takes_target, c.value_type):
        bad("FLAG_SHAPE", "arity atau tipe nilai flag berbeda dari ceiling")
        return out
    if p.value_type == "port_list":
        p_warn = p.warning_max_ports if p.warning_max_ports is not None else p.max_ports
        c_warn = c.warning_max_ports if c.warning_max_ports is not None else c.max_ports
        if (p.max_ports or 0) > (c.max_ports or 0) or (p_warn or 0) > (c_warn or 0):
            bad("LIMIT_EXCEEDS", "batas jumlah port melebihi ceiling")
    elif p.value_type == "int_range":
        p_warn = p.warning_max if p.warning_max is not None else p.allow_max
        c_warn = c.warning_max if c.warning_max is not None else c.allow_max
        if (p.allow_max or 0) > (c.allow_max or 0) or (p_warn or 0) > (c_warn or 0):
            bad("LIMIT_EXCEEDS", "batas angka melebihi ceiling")
    elif p.value_type == "number_min":
        if Decimal(p.allow_min or "0") < Decimal(c.allow_min or "0") or \
                Decimal(p.warning_min or "0") < Decimal(c.warning_min or "0"):
            bad("LIMIT_EXCEEDS", "batas bawah angka lebih longgar dari ceiling")
    elif p.value_type == "enum":
        if not set(p.allowed_values) <= set(c.allowed_values):
            bad("VALUE_NOT_ALLOWED", "nilai ALLOW tidak ada di himpunan ALLOW ceiling")
        if not set(p.warning_values) <= set(c.allowed_values) | set(c.warning_values):
            bad("VALUE_NOT_ALLOWED", "nilai WARNING tidak ada di himpunan ceiling")
    elif p.value_type == "pattern":
        if p.pattern != c.pattern:
            bad("PATTERN_DIFFERS", "pola nilai berbeda dari ceiling")
    return out


def _objects(path: str, p: ProfileRule, c: ProfileRule) -> list[Violation]:
    out: list[Violation] = []
    for name, obj in p.objects.items():
        cobj: ObjectRule | None = c.objects.get(name)
        if cobj is None:
            out.append(Violation("OBJECT_NEW", f"{path}.objects.{name}", "objek tidak ada di ceiling"))
            continue
        for verb, rule in obj.verbs.items():
            crule = cobj.verbs.get(verb)
            if crule is None:
                out.append(Violation("VERB_NEW", f"{path}.objects.{name}.{verb}", "verb tidak ada di ceiling"))
            elif not _stricter_or_equal(rule.decision, crule.decision) or _RISK[rule.risk] < _RISK[crule.risk]:
                out.append(Violation("VERB_LOOSER", f"{path}.objects.{name}.{verb}",
                                     "keputusan verb lebih longgar dari ceiling"))
        if obj.default_verb is not None and obj.default_verb != cobj.default_verb:
            out.append(Violation("VERB_DEFAULT", f"{path}.objects.{name}", "default verb berbeda dari ceiling"))
    for alias, canonical in p.object_aliases.items():
        if c.object_aliases.get(alias) != canonical:
            out.append(Violation("OBJECT_ALIAS", f"{path}.objects", "alias objek tidak ada di ceiling"))
    for arg, rule in p.object_args.items():
        crule = c.object_args.get(arg)
        if crule is None or (rule.arity, rule.pattern) != (crule.arity, crule.pattern):
            out.append(Violation("OBJECT_ARG", f"{path}.objects", "argumen objek tidak sama dengan ceiling"))
    return out


def _profile(path: str, p: ProfileRule, c: ProfileRule) -> list[Violation]:
    out: list[Violation] = []

    def bad(code: str, message: str, sub: str = "") -> None:
        out.append(Violation(code, path + sub, message))

    for flag, option in p.options.items():
        copt = c.options.get(flag)
        if copt is None:
            if option.decision != Decision.DENY:
                bad("FLAG_NEW", "flag tidak ada di ceiling", f".{flag}")
        else:
            out.extend(_option(f"{path}.{flag}", option, copt))
    for sub, rule in p.subcommands.items():
        crule = c.subcommands.get(sub)
        if crule is None or not _stricter_or_equal(rule.decision, crule.decision):
            bad("SUBCOMMAND_LOOSER", "subcommand tidak sama atau lebih longgar dari ceiling", f".{sub}")
    out.extend(_objects(path, p, c))

    if p.max_duration_seconds > c.max_duration_seconds:
        bad("DURATION_EXCEEDS", "durasi maksimum melebihi ceiling")
    if p.max_positional > c.max_positional:
        bad("POSITIONAL_EXCEEDS", "jumlah posisional melebihi ceiling")
    if p.positional is not None:
        cpos = c.positional
        if cpos is None or p.positional.pattern != cpos.pattern \
                or not _stricter_or_equal(p.positional.decision, cpos.decision) \
                or not set(cpos.deny_values) <= set(p.positional.deny_values):
            bad("POSITIONAL_LOOSER", "aturan posisional lebih longgar dari ceiling")
    if p.allow_positional_arguments and not c.allow_positional_arguments:
        bad("POSITIONAL_LOOSER", "argumen posisional tidak diizinkan ceiling")
    if p.bundled_flags and not c.bundled_flags:
        bad("BUNDLED_LOOSER", "flag bergabung tidak diizinkan ceiling")
    if p.arity_verified and not c.arity_verified:
        bad("ARITY_LOOSER", "arity belum terverifikasi di ceiling")
    if not set(c.required_options) <= set(p.required_options):
        bad("REQUIRED_MISSING", "opsi wajib ceiling hilang")
    pgroups = [tuple(g) for g in p.required_any_of]
    if any(tuple(g) not in pgroups for g in c.required_any_of):
        bad("REQUIRED_MISSING", "kelompok required_any_of ceiling hilang")
    for crule in c.companion_rules:
        match = [r for r in p.companion_rules if r.option == crule.option and set(r.any_of) == set(crule.any_of)]
        if not match or not _stricter_or_equal(match[0].decision, crule.decision):
            bad("COMPANION_MISSING", "aturan pendamping ceiling hilang atau lebih longgar")
    return out


def _target_in_space(rule: TargetRule, space: list[TargetRule]) -> bool:
    if rule.type in ("ip", "cidr"):
        net = ipaddress.ip_network(rule.value, strict=True)
        return any(s.type in ("ip", "cidr") and net.version == ipaddress.ip_network(s.value).version
                   and net.subnet_of(ipaddress.ip_network(s.value)) for s in space)
    return any(s.type == "domain" and (rule.value == s.value or
                                       (s.include_subdomains and rule.value.endswith("." + s.value)))
               for s in space)


def _pin_within(pin: list[str] | None, allowed: list[str]) -> bool:
    """True if the profile pins DNS answers at least as tightly as the ceiling."""
    return pin is not None and all(
        any(ipaddress.ip_network(p).subnet_of(ipaddress.ip_network(a)) for a in allowed) for p in pin)


def check_within(profile: ScopePolicy, ceiling: Ceiling, cpolicy: ScopePolicy) -> list[Violation]:
    """All places where `profile` is looser than the ceiling (empty list = acceptable)."""
    out: list[Violation] = []

    if profile.default_policy != "DENY":
        out.append(Violation("DEFAULT_POLICY", "default_policy", "default policy harus DENY"))
    if profile.risk_policy != cpolicy.risk_policy:
        out.append(Violation("RISK_POLICY", "risk_policy", "risk_policy berbeda dari ceiling"))
    if not set(cpolicy.global_rules.forbidden_characters) <= set(profile.global_rules.forbidden_characters):
        out.append(Violation("FORBIDDEN_CHARS", "global_rules", "karakter terlarang ceiling hilang"))
    if profile.global_rules.max_parameters > cpolicy.global_rules.max_parameters:
        out.append(Violation("LIMIT_EXCEEDS", "global_rules.max_parameters", "batas parameter melebihi ceiling"))

    # Forbidden tools: only an explicit denial (or an always_deny tool) is acceptable.
    for tool in ceiling.forbidden_tools:
        registered = profile.allowed_tools.get(tool)
        if registered is not None and not registered.always_deny:
            out.append(Violation("TOOL_FORBIDDEN", f"tools.{tool}", "tool terlarang tidak boleh diizinkan"))
        elif registered is None and tool not in profile.explicit_deny_tools:
            out.append(Violation("TOOL_NOT_DENIED", f"tools.{tool}",
                                 "tool terlarang wajib ditolak secara eksplisit"))

    # Tools, actions, profiles.
    for name, tool in profile.allowed_tools.items():
        ctool = cpolicy.allowed_tools.get(name)
        if ctool is None:
            out.append(Violation("TOOL_NEW", f"tools.{name}", "tool tidak ada di ceiling"))
            continue
        if ctool.always_deny and not tool.always_deny:
            out.append(Violation("TOOL_ALWAYS_DENY", f"tools.{name}", "tool always_deny di ceiling harus tetap always_deny"))
        for action, rule in tool.actions.items():
            crule = ctool.actions.get(action)
            where = f"tools.{name}.{action}"
            if crule is None:
                out.append(Violation("ACTION_NEW", where, "action tidak ada di ceiling"))
                continue
            if not set(rule.target_types) <= set(crule.target_types):
                out.append(Violation("TARGET_TYPE", where, "tipe target melebihi ceiling"))
            if _RISK[rule.base_risk] < _RISK[crule.base_risk]:
                out.append(Violation("RISK_LOWER", where, "base_risk lebih rendah dari ceiling"))
            out.extend(_profile(where, tool.profiles[rule.profile], ctool.profiles[crule.profile]))

    # Targets.
    space = [TargetRule.model_validate(t) for t in ceiling.target_space]
    for target in profile.allowed_targets:
        if not _target_in_space(target, space):
            out.append(Violation("TARGET_OUTSIDE", "engagement.allowed_targets",
                                 "target di luar ruang target ceiling"))
        elif any(s.tools is not None and s.overlaps(target)
                 and (target.tools is None or not set(target.tools) <= set(s.tools)) for s in space):
            out.append(Violation("TARGET_TOOLS", "engagement.allowed_targets",
                                 "pembatasan tool target lebih longgar dari ceiling"))
        elif any(s.resolves_to is not None and s.overlaps(target)
                 and not _pin_within(target.resolves_to, s.resolves_to) for s in space):
            out.append(Violation("TARGET_RESOLVE", "engagement.allowed_targets",
                                 "pembatasan DNS target lebih longgar dari ceiling"))
    return out[:200]
