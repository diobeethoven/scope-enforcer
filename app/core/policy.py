"""
Loader dan validator kebijakan (scope_rules.json).

Kebijakan adalah data yang dikendalikan administrator. Modul ini memastikan
kebijakan itu well-formed DAN tidak melanggar invarian keamanan.
Jika tidak valid -> PolicyError (fail-closed, aplikasi tidak boleh berjalan).
"""

import ipaddress
import json
import re
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.core.config import get_settings
from app.schemas.response_schema import Decision, RiskLevel

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
MIN_CIDR_PREFIX = 16


def _check_regex(pattern: str) -> None:
    """Invalid regex in the policy is a policy error (ValueError), never a raw re.error."""
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"regex tidak valid: {exc.msg}.") from exc

TargetType = Literal["ip", "cidr", "domain"]
# Action target types. "local" is a sentinel (target string "local") for tools that
# inspect only the local host; it is NOT a registrable allowed target.
ActionTargetType = Literal["ip", "cidr", "domain", "local"]
LOCAL_TARGET = "local"


class PolicyError(Exception):
    """Kebijakan tidak dapat dimuat atau tidak valid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GlobalRules(_Strict):
    max_parameters: int = Field(gt=0, le=50)
    forbidden_characters: list[str]


class TargetRule(_Strict):
    type: TargetType
    value: str
    include_subdomains: bool = False
    # None: every tool may use this target. A list: only these tools (strictest rule wins).
    tools: list[str] | None = Field(default=None, min_length=1)
    # Domain only: every address the domain resolves to must be inside one of these IPv4 networks.
    resolves_to: list[str] | None = Field(default=None, min_length=1)

    def covers_domain(self, domain: str) -> bool:
        return self.type == "domain" and (
            domain == self.value or (self.include_subdomains and domain.endswith("." + self.value)))

    def overlaps(self, other: "TargetRule") -> bool:
        """True if at least one concrete target is described by both rules."""
        if (self.type == "domain") != (other.type == "domain"):
            return False
        if self.type == "domain":
            return self.covers_domain(other.value) or other.covers_domain(self.value)
        return ipaddress.ip_network(self.value).overlaps(ipaddress.ip_network(other.value))

    @model_validator(mode="after")
    def check_value(self) -> "TargetRule":
        if self.resolves_to is not None:
            if self.type != "domain":
                raise ValueError("resolves_to hanya untuk domain.")
            for item in self.resolves_to:
                if ipaddress.ip_network(item, strict=True).version != 4:
                    raise ValueError("hanya IPv4 yang didukung.")
        if self.type == "ip":
            if ipaddress.ip_address(self.value).version != 4:
                raise ValueError("hanya IPv4 yang didukung.")
            if self.include_subdomains:
                raise ValueError("include_subdomains hanya untuk domain.")
        elif self.type == "cidr":
            net = ipaddress.ip_network(self.value, strict=True)
            if net.version != 4:
                raise ValueError("hanya IPv4 yang didukung.")
            if net.prefixlen < MIN_CIDR_PREFIX:
                raise ValueError(f"CIDR terlalu luas (lebih kecil dari /{MIN_CIDR_PREFIX}).")
            if self.include_subdomains:
                raise ValueError("include_subdomains hanya untuk domain.")
        else:
            if not DOMAIN_PATTERN.match(self.value):
                raise ValueError("format domain tidak valid (huruf kecil, tanpa wildcard).")
        return self


class OptionRule(_Strict):
    arity: Literal[0, 1] = 0
    decision: Decision
    risk: RiskLevel = RiskLevel.LOW
    reason: str | None = None
    value_type: Literal["port_list", "enum", "int_range", "text", "pattern", "number_min"] | None = None
    allowed_values: list[str] = Field(default_factory=list)
    warning_values: list[str] = Field(default_factory=list)
    max_ports: int | None = Field(default=None, gt=0, le=65535)
    warning_max_ports: int | None = Field(default=None, gt=0, le=65535)
    allow_max: int | None = Field(default=None, ge=0)      # int_range
    warning_max: int | None = Field(default=None, ge=0)    # int_range
    # Flag yang nilainya adalah target yang ditambahkan di akhir argv (mis.
    # "dnsrecon -d"): tampil tanpa nilai di parameters dan wajib TERAKHIR.
    takes_target: bool = False
    # value_type "pattern": the value must fully match this regex (else DENY).
    pattern: str | None = None
    # value_type "number_min": lower bound semantics (smaller = more aggressive).
    # value >= allow_min ALLOW; >= warning_min WARNING; below DENY. Decimal strings.
    allow_min: str | None = None
    warning_min: str | None = None

    @model_validator(mode="after")
    def check_consistency(self) -> "OptionRule":
        if self.decision == Decision.DENY:
            return self  # opsi terlarang tidak butuh aturan nilai
        if self.takes_target and self.arity != 0:
            raise ValueError("takes_target hanya untuk opsi arity 0.")
        if self.arity == 0 and self.value_type is not None:
            raise ValueError("opsi tanpa nilai (arity 0) tidak boleh punya value_type.")
        if self.arity == 1:
            if self.value_type is None:
                raise ValueError("opsi dengan nilai (arity 1) wajib punya value_type.")
            if self.value_type == "enum" and not (self.allowed_values or self.warning_values):
                raise ValueError("value_type enum wajib punya allowed_values atau warning_values.")
            if self.value_type == "int_range":
                if self.allow_max is None:
                    raise ValueError("value_type int_range wajib punya allow_max.")
                if self.warning_max is not None and self.warning_max < self.allow_max:
                    raise ValueError("warning_max tidak boleh lebih kecil dari allow_max.")
            if self.value_type == "pattern":
                if not self.pattern:
                    raise ValueError("value_type pattern wajib punya pattern.")
                _check_regex(self.pattern)
            if self.value_type == "number_min":
                try:
                    allow, warn = Decimal(self.allow_min or ""), Decimal(self.warning_min or "")
                except InvalidOperation as exc:
                    raise ValueError("number_min wajib punya allow_min dan warning_min desimal.") from exc
                if allow < 0 or warn < 0 or warn > allow:
                    raise ValueError("number_min: 0 <= warning_min <= allow_min.")
            if self.value_type == "port_list":
                if self.max_ports is None:
                    raise ValueError("value_type port_list wajib punya max_ports.")
                if self.warning_max_ports is not None and self.warning_max_ports < self.max_ports:
                    raise ValueError("warning_max_ports tidak boleh lebih kecil dari max_ports.")
        return self


class SubcommandRule(_Strict):
    decision: Decision
    risk: RiskLevel = RiskLevel.LOW
    reason: str | None = None


class PositionalRule(_Strict):
    """Explicit rule for positional arguments of an action (parameters only;
    the API target is never a positional and is counted separately)."""

    pattern: str                       # a positional must fully match this regex
    decision: Decision = Decision.ALLOW
    risk: RiskLevel = RiskLevel.LOW
    reason: str | None = None
    deny_values: list[str] = Field(default_factory=list)  # e.g. state-changing keywords

    @model_validator(mode="after")
    def check_pattern(self) -> "PositionalRule":
        _check_regex(self.pattern)
        if self.decision == Decision.DENY:
            raise ValueError("positional rule tidak boleh DENY; hapus rule agar posisional ditolak.")
        return self


class CompanionRule(_Strict):
    """If `option` is present and none of `any_of` is, apply `decision`."""

    option: str
    any_of: list[str] = Field(min_length=1)
    decision: Decision
    risk: RiskLevel = RiskLevel.MEDIUM
    reason: str | None = None


class ObjectVerbRule(_Strict):
    decision: Decision
    risk: RiskLevel = RiskLevel.LOW
    reason: str | None = None


class ObjectArgRule(_Strict):
    arity: Literal[0, 1] = 0
    pattern: str | None = None   # arity 1: the value must fully match

    @model_validator(mode="after")
    def check_pattern(self) -> "ObjectArgRule":
        if self.arity == 1:
            if not self.pattern:
                raise ValueError("object arg dengan nilai wajib punya pattern.")
            _check_regex(self.pattern)
        return self


class ObjectRule(_Strict):
    """Generic object-verb construct (e.g. `ip addr show`, later amass/shodan)."""

    # verb -> rule. The verb "*" matches any verb and the absence of a verb.
    verbs: dict[str, ObjectVerbRule] = Field(min_length=1)
    default_verb: str | None = None   # used when no verb is given (None: a verb is required)

    @model_validator(mode="after")
    def check_default(self) -> "ObjectRule":
        if self.default_verb is not None and self.default_verb not in self.verbs:
            raise ValueError("default_verb tidak ada di tabel verb.")
        return self


class ProfileRule(_Strict):
    description: str
    # Jika diisi, parameters[0] WAJIB salah satu subcommand ini.
    subcommands: dict[str, SubcommandRule] = Field(default_factory=dict)
    arity_verified: bool = True
    required_options: list[str] = Field(default_factory=list)
    allow_positional_arguments: bool = False
    max_duration_seconds: int = Field(gt=0, le=3600)
    options: dict[str, OptionRule] = Field(default_factory=dict)
    # ---- Phase 2 constructs (all optional; defaults keep the old behaviour) ----
    max_positional: int = Field(default=0, ge=0, le=20)
    positional: PositionalRule | None = None
    required_any_of: list[list[str]] = Field(default_factory=list)
    companion_rules: list[CompanionRule] = Field(default_factory=list)
    bundled_flags: bool = False       # "-tuln" == "-t -u -l -n" (only known arity-0 flags)
    objects: dict[str, ObjectRule] = Field(default_factory=dict)       # canonical object -> rule
    object_aliases: dict[str, str] = Field(default_factory=dict)       # alias -> canonical object
    object_args: dict[str, ObjectArgRule] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check_phase2(self) -> "ProfileRule":
        if self.max_positional > 0 and self.positional is None:
            raise ValueError("max_positional > 0 wajib punya aturan positional.")
        if self.positional is not None and self.max_positional == 0:
            raise ValueError("aturan positional tanpa max_positional.")
        if self.positional is not None and self.allow_positional_arguments:
            raise ValueError("positional dan allow_positional_arguments tidak boleh bersamaan.")
        for group in self.required_any_of:
            if not group:
                raise ValueError("required_any_of: grup kosong.")
            for name in group:
                if name not in self.options or self.options[name].decision == Decision.DENY:
                    raise ValueError(f"required_any_of: '{name}' tidak valid.")
        for rule in self.companion_rules:
            if rule.option not in self.options or rule.decision == Decision.ALLOW:
                raise ValueError(f"companion rule untuk '{rule.option}' tidak valid.")
            for name in rule.any_of:
                if name not in self.options or self.options[name].decision == Decision.DENY:
                    raise ValueError(f"companion rule: '{name}' tidak valid.")
        if self.bundled_flags:
            pass  # bundles are expanded only to known arity-0 options at validation time
        if self.objects:
            if self.subcommands:
                raise ValueError("objects dan subcommands tidak boleh bersamaan.")
            for alias, canonical in self.object_aliases.items():
                if canonical not in self.objects:
                    raise ValueError(f"alias '{alias}' merujuk objek yang tidak ada.")
            for name in self.objects:
                if self.object_aliases.get(name, name) != name:
                    raise ValueError(f"objek '{name}' adalah alias objek lain.")
        elif self.object_aliases or self.object_args:
            raise ValueError("object_aliases/object_args tanpa objects.")
        return self

    @model_validator(mode="after")
    def check_required(self) -> "ProfileRule":
        for name in self.required_options:
            if name not in self.options:
                raise ValueError(f"required option '{name}' tidak didefinisikan.")
            if self.options[name].decision == Decision.DENY:
                raise ValueError(f"required option '{name}' tidak boleh berstatus DENY.")
        return self


class ActionRule(_Strict):
    profile: str
    target_types: list[ActionTargetType] = Field(min_length=1)
    base_risk: RiskLevel = RiskLevel.LOW


class ToolRule(_Strict):
    actions: dict[str, ActionRule] = Field(min_length=1)
    profiles: dict[str, ProfileRule] = Field(min_length=1)
    # Tool denied whatever the flags, target or action (e.g. packet sniffing).
    always_deny: bool = False
    always_deny_reason: str | None = None

    @model_validator(mode="after")
    def check_profiles_exist(self) -> "ToolRule":
        if self.always_deny_reason is not None and not self.always_deny:
            raise ValueError("always_deny_reason tanpa always_deny.")
        for action, rule in self.actions.items():
            if "local" in rule.target_types and len(rule.target_types) != 1:
                raise ValueError(f"action '{action}': local tidak boleh dicampur dengan target jaringan.")
        for action, rule in self.actions.items():
            if rule.profile not in self.profiles:
                raise ValueError(f"action '{action}' merujuk profile '{rule.profile}' yang tidak ada.")
        return self


class ExplicitDenyRule(_Strict):
    """A tool that is denied by name with a stated reason (e.g. rm, sudo, curl)."""

    reason: str = Field(min_length=1, max_length=400)


class ScopePolicy(_Strict):
    policy_version: str = Field(min_length=1)
    profile_id: str | None = None      # set for policies that come from the policy store
    scope_name: str = Field(min_length=1)
    # Masa berlaku engagement (opsional). Di luar jendela ini semua permintaan DENY.
    valid_from: AwareDatetime | None = None
    valid_until: AwareDatetime | None = None
    default_policy: Literal["DENY"]  # kebijakan default WAJIB DENY
    global_rules: GlobalRules
    # Daftar kosong adalah kebijakan VALID: semua target di luar scope -> DENY.
    allowed_targets: list[TargetRule]
    allowed_tools: dict[str, ToolRule] = Field(min_length=1)
    risk_policy: dict[RiskLevel, Decision]
    explicit_deny_tools: dict[str, ExplicitDenyRule] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check_validity_window(self) -> "ScopePolicy":
        if self.valid_from and self.valid_until and self.valid_until <= self.valid_from:
            raise ValueError("valid_until harus setelah valid_from.")
        return self

    @model_validator(mode="after")
    def check_explicit_deny(self) -> "ScopePolicy":
        overlap = set(self.explicit_deny_tools) & set(self.allowed_tools)
        if overlap:
            raise ValueError("tool tidak boleh sekaligus allowed dan explicit deny.")
        return self

    @model_validator(mode="after")
    def check_risk_policy(self) -> "ScopePolicy":
        if set(self.risk_policy) != set(RiskLevel):
            raise ValueError("risk_policy harus mendefinisikan LOW, MEDIUM, dan HIGH.")
        if self.risk_policy[RiskLevel.HIGH] != Decision.DENY:
            raise ValueError("risk HIGH harus selalu DENY.")
        if self.risk_policy[RiskLevel.MEDIUM] == Decision.ALLOW:
            raise ValueError("risk MEDIUM tidak boleh langsung ALLOW.")
        return self


def load_policy(path: Path) -> ScopePolicy:
    """Memuat dan memvalidasi kebijakan dari file. Gagal -> PolicyError."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "meta" in data:  # format v2 (riset ATT&CK)
            from app.core.policy_v2 import compile_v2

            data = compile_v2(data)
        return ScopePolicy.model_validate(data)
    except (OSError, ValueError, RecursionError, ValidationError, KeyError, TypeError) as exc:
        raise PolicyError(f"Kebijakan tidak valid atau tidak dapat dimuat: {exc}") from exc


@lru_cache
def get_policy() -> ScopePolicy:
    """Kebijakan dimuat sekali. Perubahan kebijakan butuh restart service."""
    return load_policy(get_settings().scope_rules_path)
