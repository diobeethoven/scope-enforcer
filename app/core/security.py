"""
Keamanan API: verifikasi Bearer Token dan pembatas ukuran request.

- Perbandingan token memakai SHA-256 + hmac.compare_digest.
- Tidak membedakan alasan kegagalan (hilang / salah / format rusak).
- Fail-closed: error apa pun -> tidak terautentikasi.
- Token tidak pernah dimasukkan ke pesan error atau log.
"""

import hashlib
import hmac
from typing import Any

from app.core.config import get_settings

MAX_BODY_BYTES = 16 * 1024
MAX_TOKEN_LENGTH = 512


class BodyTooLarge(Exception):
    """Body request melebihi batas atau Content-Length tidak valid."""


def extract_bearer_token(header: Any) -> str | None:
    """Ambil token dari 'Authorization: Bearer <token>'. Format lain -> None."""
    if not isinstance(header, str):
        return None
    parts = header.split(" ")
    if len(parts) != 2:
        return None
    scheme, token = parts
    if scheme.lower() != "bearer" or not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    return token


def verify_token(provided: Any, secret: Any) -> bool:
    """Perbandingan token yang aman. Tidak pernah melempar exception."""
    try:
        if not isinstance(provided, str) or not isinstance(secret, str):
            return False
        if not provided or not secret:
            return False
        digest_a = hashlib.sha256(provided.encode("utf-8")).digest()
        digest_b = hashlib.sha256(secret.encode("utf-8")).digest()
        return hmac.compare_digest(digest_a, digest_b)
    except Exception:
        return False


def is_authenticated(authorization_header: Any) -> bool:
    """True hanya jika header berisi Bearer Token yang sama dengan API_SECRET."""
    try:
        token = extract_bearer_token(authorization_header)
        if token is None:
            return False
        return verify_token(token, get_settings().api_secret.get_secret_value())
    except Exception:
        return False


async def read_limited_body(request: Any, limit: int = MAX_BODY_BYTES) -> bytes:
    """
    Membaca body dengan batas ukuran.
    Content-Length diperiksa dulu, lalu aliran body dihitung saat dibaca.
    Melebihi batas atau Content-Length tidak valid -> BodyTooLarge.
    """
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            too_large = int(declared) > limit
        except ValueError:
            too_large = True
        if too_large:
            raise BodyTooLarge()

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise BodyTooLarge()
        chunks.append(chunk)
    return b"".join(chunks)


def is_approval_authenticated(authorization_header: Any) -> bool:
    """True only for the dedicated approval token (APPROVAL_API_SECRET); never for the other tokens."""
    try:
        token = extract_bearer_token(authorization_header)
        secret = getattr(get_settings(), "approval_api_secret", None)
        if token is None or secret is None:
            return False
        return verify_token(token, secret.get_secret_value())
    except Exception:
        return False
