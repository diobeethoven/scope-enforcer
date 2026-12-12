"""
Strict model of the policy FILE (format v2, schema_version 1) used for uploads.

The compiler (`policy_v2.compile_v2`) reads only the keys it knows and silently ignores
the rest. An uploaded file must not carry unknown fields, so this module validates the
whole document first (`extra="forbid"` everywhere) and bounds sizes and lengths.
`policy.schema.json` is generated from these models (no extra dependency).

Display-only fields (`source`, `sources`, `description`, ...) never influence a decision:
the compiler does not read them.
"""

import json
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Category = Literal["allow", "warning", "deny"]
SourceType = Literal["tool_doc", "mitre_attack", "standard", "journal", "design_decision"]

Short = Annotated[str, StringConstraints(max_length=300)]
Reason = Annotated[str, StringConstraints(min_length=1, max_length=400)]
Technique = Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]
ProfileId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")]
Version = Annotated[str, StringConstraints(pattern=r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$")]
ToolName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,32}$")]
# Tool keys inside the file may use research names with capitals (e.g. theHarvester, which
# can never match a request tool name and is therefore never compiled).
FileToolName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{1,32}$")]
Pattern = Annotated[str, StringConstraints(min_length=1, max_length=200)]

MAX_TOOLS = 100
MAX_FLAGS_PER_TOOL = 400
MAX_SOURCES = 8
MAX_NESTING_DEPTH = 40


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceRef(_Strict):
    """Where a rule or threshold comes from. `verified` is true only when the reference was
    actually checked against the cited source."""

    type: SourceType
    ref: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    note: Short = ""
    verified: bool = False
    # What the reference backs: that the flag exists, its arity, or the DECISION itself.
    supports: Literal["existence", "arity", "decision"] = "decision"


class Meta(_Strict):
    policy_version: Version
    attack_version: Short
    attack_spec_version: Short
    scope: list[Short]
    decision_precedence: list[Short]
    # Store metadata (required for uploads, see PolicyFile.for_store).
    profile_id: ProfileId | None = None
    schema_version: Literal[1] | None = None
    created_at: Annotated[str, StringConstraints(max_length=40)] | None = None
    created_by: Annotated[str, StringConstraints(max_length=64)] | None = None
    parent_version: Short | None = None
    description: Annotated[str, StringConstraints(max_length=1000)] | None = None


class AllowedTarget(_Strict):
    type: Literal["ip", "cidr", "domain"]
    value: Annotated[str, StringConstraints(max_length=253)]
    include_subdomains: bool = False
    tools: list[ToolName] | None = Field(default=None, min_length=1, max_length=MAX_TOOLS)
    resolves_to: list[Annotated[str, StringConstraints(max_length=18)]] | None = Field(
        default=None, min_length=1, max_length=50)


class Engagement(_Strict):
    allowed_targets: list[AllowedTarget] = Field(max_length=200)
    scope_name: Short
    valid_from: Annotated[str, StringConstraints(max_length=32)] | None = None
    valid_until: Annotated[str, StringConstraints(max_length=32)] | None = None


class Defaults(_Strict):
    unknown_tool: Category
    unknown_flag: Category
    unknown_value: Category
    max_targets_per_command: int = Field(ge=1, le=1)
    unknown_subcommand: Category


class AttackScopePolicy(_Strict):
    source: Short
    allowed_tactics: list[Short]
    technique_all_tactics_allowed: Short
    technique_some_tactics_outside: Category
    technique_all_tactics_outside: Category


class TechniqueEntry(_Strict):
    name: Short
    scope_status: Literal["in_scope", "out_of_scope", "mixed"]
    tactics: list[Short] = Field(min_length=1)


class Numeric(_Strict):
    direction: Literal["max", "min"] | None = None
    allow_max: int | None = Field(default=None, ge=0, le=1_000_000)
    warning_max: int | None = Field(default=None, ge=0, le=1_000_000)
    allow_min: float | None = Field(default=None, ge=0, le=1_000_000)
    warning_min: float | None = Field(default=None, ge=0, le=1_000_000)

    @model_validator(mode="after")
    def check_shape(self) -> "Numeric":
        if self.direction == "min":
            if self.allow_min is None or self.warning_min is None or self.allow_max or self.warning_max:
                raise ValueError("numeric min wajib allow_min dan warning_min saja.")
        elif self.allow_max is None or self.warning_max is None or self.allow_min or self.warning_min:
            raise ValueError("numeric max wajib allow_max dan warning_max saja.")
        return self


class PortList(_Strict):
    max_ports: int = Field(gt=0, le=65535)
    warning_max_ports: int = Field(gt=0, le=65535)


class Flag(_Strict):
    techniques: list[Technique] = Field(max_length=10)
    category: Category
    reason: Reason
    source: Short | None = None                       # legacy single reference (display only)
    sources: list[SourceRef] = Field(default_factory=list, max_length=MAX_SOURCES)
    arity: Literal[0, 1, "target", "deny"]
    numeric: Numeric | None = None
    values: dict[Annotated[str, StringConstraints(max_length=64)], Category] | None = None
    port_list: PortList | None = None
    pattern: Pattern | None = None
    free_text: Literal[True] | None = None


class ToolDefault(_Strict):
    techniques: list[Technique] = Field(max_length=10)
    category: Category
    reason: Reason
    source: Short | None = None
    sources: list[SourceRef] = Field(default_factory=list, max_length=MAX_SOURCES)


class Subcommand(_Strict):
    techniques: list[Technique] = Field(max_length=10)
    category: Category
    reason: Reason
    source: Short | None = None
    sources: list[SourceRef] = Field(default_factory=list, max_length=MAX_SOURCES)


class Verb(_Strict):
    category: Category
    reason: Reason


class ObjectSpec(_Strict):
    aliases: list[ToolName] = Field(max_length=20)
    techniques: list[Technique] = Field(max_length=10)
    verbs: dict[Annotated[str, StringConstraints(max_length=32)], Verb] = Field(min_length=1, max_length=60)
    source: Short | None = None
    sources: list[SourceRef] = Field(default_factory=list, max_length=MAX_SOURCES)
    default_verb: Annotated[str, StringConstraints(max_length=32)] | None = None


class ObjectArg(_Strict):
    arity: Literal[0, 1]
    pattern: Pattern | None = None


class Tool(_Strict):
    kind: Annotated[str, StringConstraints(max_length=32)]
    arity_verified: bool
    default: ToolDefault | None = None
    flags: dict[Annotated[str, StringConstraints(max_length=64)], Flag] | None = Field(
        default=None, max_length=MAX_FLAGS_PER_TOOL)
    subcommands: dict[Annotated[str, StringConstraints(max_length=64)], Subcommand] | None = None
    installed: bool | None = None
    tested_version: Annotated[str, StringConstraints(min_length=1, max_length=100)] | None = None
    always_deny: bool | None = None
    objects: dict[ToolName, ObjectSpec] | None = None
    object_args: dict[Annotated[str, StringConstraints(max_length=32)], ObjectArg] | None = None
    object_args_allowed: list[Annotated[str, StringConstraints(max_length=32)]] | None = None


class GlobalRules(_Strict):
    max_parameters: int = Field(gt=0, le=50)
    forbidden_characters: list[Annotated[str, StringConstraints(min_length=1, max_length=1)]]


class PositionalSpec(_Strict):
    pattern: Pattern
    category: Category = "allow"
    reason: Reason | None = None
    deny_values: list[Annotated[str, StringConstraints(max_length=32)]] = Field(default_factory=list, max_length=50)


class CompanionSpec(_Strict):
    option: Annotated[str, StringConstraints(max_length=64)]
    any_of: list[Annotated[str, StringConstraints(max_length=64)]] = Field(min_length=1)
    category: Category
    reason: Reason | None = None


class ActionSpec(_Strict):
    target_types: list[Literal["ip", "cidr", "domain", "local"]] = Field(min_length=1)
    base_risk: Literal["LOW", "MEDIUM", "HIGH"]
    max_duration_seconds: int = Field(gt=0, le=3600)
    required_options: list[Annotated[str, StringConstraints(max_length=64)]] | None = None
    required_any_of: list[list[Annotated[str, StringConstraints(max_length=64)]]] | None = None
    bundled_flags: bool | None = None
    max_positional: int | None = Field(default=None, ge=0, le=20)
    positional: PositionalSpec | None = None
    companion_rules: list[CompanionSpec] | None = None


class Runtime(_Strict):
    default_policy: Literal["DENY"]
    global_rules: GlobalRules
    risk_policy: dict[Literal["LOW", "MEDIUM", "HIGH"], Literal["ALLOW", "WARNING", "DENY"]]
    unverified_arity_max_decision: Category
    force_deny: dict[FileToolName, list[Annotated[str, StringConstraints(max_length=64)]]]
    actions: dict[FileToolName, dict[Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,64}$")], ActionSpec]]
    actions_pending: dict[FileToolName, dict[Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,64}$")], ActionSpec]]


class ExplicitDeny(_Strict):
    reason: Reason
    source: Short | None = None
    sources: list[SourceRef] = Field(default_factory=list, max_length=MAX_SOURCES)


class PolicyFile(_Strict):
    meta: Meta
    engagement: Engagement
    defaults: Defaults
    attack_scope_policy: AttackScopePolicy
    tools: dict[FileToolName, Tool] = Field(max_length=MAX_TOOLS)
    technique_catalog: dict[Technique, TechniqueEntry]
    runtime: Runtime
    explicit_deny_tools: dict[ToolName, ExplicitDeny] | None = None


STORE_META_FIELDS = ("profile_id", "schema_version", "created_at", "created_by", "description")


class PolicyFileError(Exception):
    """The document is not an acceptable policy file. `errors` holds short, value-free messages."""

    def __init__(self, code: str, errors: list[str]) -> None:
        super().__init__(code)
        self.code = code
        self.errors = errors[:20]


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate_key")
        out[key] = value
    return out


def _bad_constant(_: str) -> Any:
    raise ValueError("bad_constant")


def parse_json_strict(raw: bytes) -> dict[str, Any]:
    """JSON object only: no duplicate keys, no NaN/Infinity, bounded nesting."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyFileError("invalid_json", ["bukan UTF-8 yang valid"]) from exc
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_bad_constant)
    except RecursionError as exc:
        raise PolicyFileError("invalid_json", ["JSON terlalu dalam"]) from exc
    except ValueError as exc:
        if str(exc) == "duplicate_key":
            raise PolicyFileError("duplicate_key", ["kunci JSON duplikat"]) from exc
        raise PolicyFileError("invalid_json", ["JSON tidak valid"]) from exc
    if not isinstance(data, dict):
        raise PolicyFileError("invalid_json", ["dokumen harus berupa objek JSON"])
    if _depth(data) > MAX_NESTING_DEPTH:
        raise PolicyFileError("invalid_json", ["JSON terlalu dalam"])
    return data


def _depth(node: Any, level: int = 1) -> int:
    if level > MAX_NESTING_DEPTH:
        return level
    if isinstance(node, dict):
        return max((_depth(v, level + 1) for v in node.values()), default=level)
    if isinstance(node, list):
        return max((_depth(v, level + 1) for v in node), default=level)
    return level


def collect_patterns(data: Any) -> list[str]:
    """Every regex string in the raw document (key "pattern"), before anything is compiled."""
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "pattern" and isinstance(value, str):
                    found.append(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return found


def validate_document(data: dict[str, Any], *, for_store: bool) -> PolicyFile:
    """Strict schema check. Messages carry only the location and type of each problem."""
    from pydantic import ValidationError

    try:
        doc = PolicyFile.model_validate(data)
    except ValidationError as exc:
        errors = [".".join(str(p) for p in e["loc"])[:120] + ": " + e["type"] for e in exc.errors()[:20]]
        raise PolicyFileError("schema", errors) from exc
    if for_store:
        missing = [f for f in STORE_META_FIELDS if getattr(doc.meta, f) is None]
        if missing:
            raise PolicyFileError("schema", [f"meta.{f}: missing" for f in missing])
        if not re.fullmatch(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{5,16}(Z|[+-][0-9]{2}:[0-9]{2})$", doc.meta.created_at or ""):
            raise PolicyFileError("schema", ["meta.created_at: bukan waktu ISO 8601"])
    return doc


def coverage_report(doc: PolicyFile) -> dict[str, Any]:
    """Share of rules (flags of compiled tools + explicit denies) with a VERIFIED source."""
    total = verified = decision_verified = 0
    by_type: dict[str, int] = {}
    unverified_tools: dict[str, int] = {}
    compiled = set(doc.runtime.actions)
    for name in compiled:
        for flag in (doc.tools[name].flags or {}).values():
            total += 1
            ok = any(s.verified for s in flag.sources)
            verified += ok
            decision_verified += any(s.verified and s.supports == "decision" for s in flag.sources)
            for source in flag.sources:
                by_type[source.type] = by_type.get(source.type, 0) + 1
            if not ok:
                unverified_tools[name] = unverified_tools.get(name, 0) + 1
    for rule in (doc.explicit_deny_tools or {}).values():
        total += 1
        verified += any(s.verified for s in rule.sources)
        decision_verified += any(s.verified and s.supports == "decision" for s in rule.sources)
        for source in rule.sources:
            by_type[source.type] = by_type.get(source.type, 0) + 1
    return {
        "rules_total": total,
        "rules_with_verified_source": verified,
        "verified_percent": round(100.0 * verified / total, 1) if total else 0.0,
        "rules_with_verified_decision_source": decision_verified,
        "verified_decision_percent": round(100.0 * decision_verified / total, 1) if total else 0.0,
        "sources_by_type": dict(sorted(by_type.items())),
        "rules_without_verified_source_by_tool": dict(sorted(unverified_tools.items())),
    }


def json_schema() -> dict[str, Any]:
    schema = PolicyFile.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "Scope Enforcer policy file (format v2, schema_version 1)"
    return schema
