"""
Schema request untuk Scope Enforcer.

Hanya memeriksa BENTUK data (tipe, panjang, karakter yang diperbolehkan).
Keputusan apakah target/tool/parameter diizinkan dibuat oleh modul lain.

Raw shell command tidak diterima: command selalu dipecah menjadi
tool, target, dan array parameter.
"""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

MAX_PARAMETERS = 20
MAX_PARAMETER_LENGTH = 128

REQUEST_ID_PATTERN = r"^[A-Za-z0-9_\-]{1,64}$"
TOOL_PATTERN = r"^[a-z0-9_\-]{1,32}$"
ACTION_PATTERN = r"^[a-z0-9_]{1,64}$"
# Mencakup IPv4, CIDR, domain, subdomain. Tanpa spasi atau karakter shell.
TARGET_PATTERN = r"^[A-Za-z0-9.:/_\-]{1,253}$"
REQUESTED_BY_PATTERN = r"^[A-Za-z0-9_\-]{1,64}$"

ParameterStr = Annotated[
    str, StringConstraints(min_length=1, max_length=MAX_PARAMETER_LENGTH)
]


class CommandRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    request_id: str = Field(..., pattern=REQUEST_ID_PATTERN)
    tool: str = Field(..., pattern=TOOL_PATTERN)
    action: str = Field(..., pattern=ACTION_PATTERN)
    target: str = Field(..., pattern=TARGET_PATTERN)
    parameters: list[ParameterStr] = Field(..., max_length=MAX_PARAMETERS)
    requested_by: str = Field(..., pattern=REQUESTED_BY_PATTERN)

    @field_validator("parameters")
    @classmethod
    def reject_control_characters(cls, value: list[str]) -> list[str]:
        for item in value:
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
                raise ValueError("parameters mengandung karakter kontrol.")
        return value
