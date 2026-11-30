"""
Schema response Scope Enforcer.

Aturan konsistensi ditegakkan di dalam model:
- execution_allowed == True  <=>  decision == ALLOW
- decision ALLOW hanya sah jika seluruh flag validasi True
"""

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.reason_codes import CODES, FIELDS, MAX_MESSAGE_LENGTH


class Decision(str, Enum):
    ALLOW = "ALLOW"
    WARNING = "WARNING"
    DENY = "DENY"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ValidationFlags(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command_valid: bool
    target_valid: bool
    tool_valid: bool
    parameters_valid: bool

    def all_valid(self) -> bool:
        return (
            self.command_valid
            and self.target_valid
            and self.tool_valid
            and self.parameters_valid
        )


class ReasonDetail(BaseModel):
    """Structured reason: one violation (DENY) or consideration (WARNING)."""

    model_config = ConfigDict(extra="forbid")

    code: str
    severity: Literal["violation", "warning"]
    field: str
    message: str = Field(max_length=MAX_MESSAGE_LENGTH)

    @model_validator(mode="after")
    def closed_list(self) -> "ReasonDetail":
        info = CODES.get(self.code)
        if info is None or info.kind != self.severity or self.field not in FIELDS:
            raise ValueError("reason code tidak dikenal.")
        return self


class CheckResult(BaseModel):
    """A check that PASSED."""

    model_config = ConfigDict(extra="forbid")

    code: str
    field: str
    message: str = Field(max_length=MAX_MESSAGE_LENGTH)

    @model_validator(mode="after")
    def closed_list(self) -> "CheckResult":
        info = CODES.get(self.code)
        if info is None or info.kind != "check" or self.field not in FIELDS:
            raise ValueError("check code tidak dikenal.")
        return self


def make_detail(code: str) -> ReasonDetail:
    info = CODES[code]
    return ReasonDetail(code=code, severity=info.kind, field=info.field, message=info.message)


def make_check(code: str) -> CheckResult:
    info = CODES[code]
    return CheckResult(code=code, field=info.field, message=info.message)


class ValidationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    decision: Decision
    risk_level: RiskLevel
    execution_allowed: bool
    reasons: list[str] = Field(default_factory=list)
    validation: ValidationFlags
    policy_version: str
    authorization: dict | None = None
    reason_details: list[ReasonDetail] = Field(default_factory=list)
    checks: list[CheckResult] = Field(default_factory=list)
    # Which profile/file decided this (additive; "legacy" = the single-file mode).
    profile_id: str | None = None
    policy_sha256: str | None = None
    # WARNING only, and only when APPROVAL_ENABLED: may a human approve it? Display only; never changes
    # the decision. None (the default) is left out of the JSON by the route.
    approvable: bool | None = None

    @model_validator(mode="after")
    def enforce_consistency(self) -> "ValidationResponse":
        if self.decision == Decision.ALLOW and self.reason_details:
            raise ValueError("ALLOW tidak boleh memiliki reason_details.")
        if self.authorization is not None and self.decision != Decision.ALLOW:
            raise ValueError("authorization hanya boleh ada pada decision ALLOW.")
        if self.approvable is not None and self.decision != Decision.WARNING:
            raise ValueError("approvable hanya boleh ada pada decision WARNING.")
        is_allow = self.decision == Decision.ALLOW
        if self.execution_allowed != is_allow:
            raise ValueError(
                "execution_allowed harus True hanya jika decision == ALLOW."
            )
        if is_allow and not self.validation.all_valid():
            raise ValueError("ALLOW tidak sah jika ada validasi yang gagal.")
        return self


class ErrorResponse(BaseModel):
    """Format error yang konsisten untuk semua endpoint."""

    model_config = ConfigDict(extra="forbid")

    error: str
    detail: str
    request_id: str | None = None
