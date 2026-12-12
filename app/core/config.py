"""
Konfigurasi aplikasi Scope Enforcer.

Membaca nilai dari file .env / environment variable, memvalidasinya,
dan menyediakannya sebagai objek Settings bertipe.

Prinsip: fail-closed. Jika konfigurasi wajib (terutama API_SECRET)
tidak valid, aplikasi TIDAK boleh berjalan.
"""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Root proyek = dua tingkat di atas file ini (app/core/config.py -> scope-enforcer/)
BASE_DIR = Path(__file__).resolve().parents[2]

MIN_SECRET_LENGTH = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Metadata aplikasi
    app_name: str = "Scope Enforcer"
    app_env: str = "production"

    # Secret autentikasi Bearer Token (wajib, tanpa default)
    api_secret: SecretStr = Field(...)

    # Secret terpisah untuk tanda tangan otorisasi (wajib, berbeda dari api_secret)
    signing_secret: SecretStr = Field(...)
    auth_ttl_seconds: int = Field(default=60, ge=5, le=300)

    # Lokasi file kebijakan dan history
    scope_rules_path: Path = Path("policy_v2/scope_rules.v2.json")
    history_log_path: Path = Path("app/storage/history_log.jsonl")
    # Rantai hash (HMAC) pada history log, agar perubahan terdeteksi. Off: format record tidak berubah.
    history_hash_chain: bool = False

    # Aturan berbasis sesi per requested_by (in-memory, satu proses). Off: setiap perintah dinilai sendiri.
    session_rules_enabled: bool = False
    session_window_seconds: int = Field(default=600, ge=10, le=86400)
    session_max_requests: int = Field(default=30, ge=1, le=1000)
    session_max_denials: int = Field(default=5, ge=1, le=1000)
    session_max_targets: int = Field(default=5, ge=1, le=1000)

    # Konfigurasi server
    host: str = "127.0.0.1"
    port: int = 8000

    # Policy store (versioned profiles, one active pointer). Off by default: the old
    # single-file behaviour is unchanged until the store is installed and enabled.
    policy_store_enabled: bool = False
    policy_data_dir: Path = Path("/var/lib/scope-enforcer")
    ceiling_path: Path = Path("app/storage/ceiling.json")
    # Separate bearer token for /admin/v1 (the validation token cannot call admin and vice versa).
    admin_api_secret: SecretStr | None = None
    admin_allowed_ips: list[str] = Field(default_factory=lambda: ["192.168.140.1"])
    admin_max_upload_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=16 * 1024 * 1024)
    # Authorization format issued by /api/v1/validate: 1 (legacy) or 2 (binds profile_id and
    # policy_sha256). Switch to 2 only after VM 1 accepts both.
    auth_version_issue: int = Field(default=1, ge=1, le=2)

    # Human approval of WARNING decisions (Phase 4). Off by default: /api/v1/approve does not exist
    # (404) and /validate responses are exactly as before.
    approval_enabled: bool = False
    # Separate bearer token for /api/v1/approve (neither the validation nor the admin token works there).
    approval_api_secret: SecretStr | None = None
    approval_data_dir: Path = Path("/var/lib/scope-enforcer/approvals")
    approval_window_seconds: int = Field(default=300, ge=30, le=900)
    # The approver must be the same label as the requester of the WARNING (VM 2 cannot verify identity).
    approval_require_same_requester: bool = True

    @field_validator("api_secret")
    @classmethod
    def validate_secret_strength(cls, value: SecretStr) -> SecretStr:
        secret = value.get_secret_value()
        if len(secret) < MIN_SECRET_LENGTH:
            raise ValueError(
                f"API_SECRET minimal {MIN_SECRET_LENGTH} karakter."
            )
        if secret.startswith("replace-with"):
            raise ValueError("API_SECRET masih berisi nilai contoh.")
        return value

    @field_validator("signing_secret")
    @classmethod
    def validate_signing_secret(cls, value: SecretStr) -> SecretStr:
        secret = value.get_secret_value()
        if len(secret) < MIN_SECRET_LENGTH:
            raise ValueError(f"SIGNING_SECRET minimal {MIN_SECRET_LENGTH} karakter.")
        if secret.startswith("replace-with"):
            raise ValueError("SIGNING_SECRET masih berisi nilai contoh.")
        return value

    @model_validator(mode="after")
    def secrets_must_differ(self) -> "Settings":
        if self.api_secret.get_secret_value() == self.signing_secret.get_secret_value():
            raise ValueError("SIGNING_SECRET tidak boleh sama dengan API_SECRET.")
        if self.admin_api_secret is not None:
            admin = self.admin_api_secret.get_secret_value()
            if len(admin) < MIN_SECRET_LENGTH:
                raise ValueError(f"ADMIN_API_SECRET minimal {MIN_SECRET_LENGTH} karakter.")
            if admin.startswith("replace-with"):
                raise ValueError("ADMIN_API_SECRET masih berisi nilai contoh.")
            if admin in (self.api_secret.get_secret_value(), self.signing_secret.get_secret_value()):
                raise ValueError("ADMIN_API_SECRET harus berbeda dari API_SECRET dan SIGNING_SECRET.")
        if self.approval_api_secret is not None:
            appr = self.approval_api_secret.get_secret_value()
            if len(appr) < MIN_SECRET_LENGTH:
                raise ValueError(f"APPROVAL_API_SECRET minimal {MIN_SECRET_LENGTH} karakter.")
            if appr.startswith("replace-with"):
                raise ValueError("APPROVAL_API_SECRET masih berisi nilai contoh.")
            others = {self.api_secret.get_secret_value(), self.signing_secret.get_secret_value()}
            if self.admin_api_secret is not None:
                others.add(self.admin_api_secret.get_secret_value())
            if appr in others:
                raise ValueError("APPROVAL_API_SECRET harus berbeda dari semua secret lain.")
        if self.approval_enabled and self.approval_api_secret is None:
            raise ValueError("APPROVAL_ENABLED membutuhkan APPROVAL_API_SECRET.")
        if self.policy_store_enabled and self.admin_api_secret is None:
            raise ValueError("POLICY_STORE_ENABLED membutuhkan ADMIN_API_SECRET.")
        return self

    @field_validator("scope_rules_path", "history_log_path", "ceiling_path", "approval_data_dir")
    @classmethod
    def make_absolute(cls, value: Path) -> Path:
        # Path relatif dihitung dari root proyek, bukan dari working directory.
        if not value.is_absolute():
            value = BASE_DIR / value
        return value.resolve()


@lru_cache
def get_settings() -> Settings:
    """Memuat Settings sekali saja (cached)."""
    return Settings()
