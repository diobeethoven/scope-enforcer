"""
Rantai hash untuk history log (opsional, HISTORY_HASH_CHAIN=true).

Setiap record mendapat "prev_hash" dan "hash" = HMAC-SHA256(SIGNING_SECRET, record). Record yang
diubah, disisipkan, atau dihapus di tengah akan memutus rantai. Pemotongan di EKOR tidak dapat
dideteksi dari file saja: catat hash terakhir (keluaran verifikasi) di tempat lain.

Verifikasi:  python -m app.core.log_chain [path]
"""

import hashlib
import hmac
import json
import os
import sys
from typing import Any, Iterable

GENESIS = "0" * 64
_DOMAIN = b"scope-enforcer/history/v1\n"
_TAIL_BYTES = 256 * 1024


def record_hash(record: dict[str, Any], key: str) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    payload = json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hmac.new(key.encode("utf-8"), _DOMAIN + payload, hashlib.sha256).hexdigest()


def last_hash(fd: int) -> str:
    """Hash record terakhir (GENESIS jika file kosong atau record terakhir belum dirantai).
    Ekor yang rusak -> exception, sehingga pemanggil gagal tertutup."""
    size = os.fstat(fd).st_size
    if size == 0:
        return GENESIS
    tail = os.pread(fd, min(size, _TAIL_BYTES), max(0, size - _TAIL_BYTES))
    if not tail.endswith(b"\n"):
        raise ValueError("record terakhir tidak lengkap")
    record = json.loads(tail[:-1].rsplit(b"\n", 1)[-1])
    return record.get("hash", GENESIS)


def verify_lines(lines: Iterable[str], key: str) -> tuple[bool, str]:
    """(utuh, keterangan). Record lama tanpa hash hanya boleh berada SEBELUM rantai dimulai."""
    previous, chained, number = GENESIS, 0, 0
    for number, line in enumerate(lines, 1):
        try:
            record = json.loads(line)
            if "hash" not in record:
                if chained:
                    return False, f"baris {number}: record tanpa hash di tengah rantai"
                continue
            if record["prev_hash"] != previous:
                return False, f"baris {number}: rantai terputus (ada record dihapus atau disisipkan)"
            if not hmac.compare_digest(record["hash"], record_hash(record, key)):
                return False, f"baris {number}: isi record berubah"
        except (ValueError, KeyError, TypeError):
            return False, f"baris {number}: record tidak dapat dibaca"
        previous, chained = record["hash"], chained + 1
    return True, f"utuh: {chained} record berantai dari {number} baris; hash terakhir {previous}"


def main(argv: list[str]) -> int:
    from app.core.config import get_settings

    settings = get_settings()
    path = argv[0] if argv else settings.history_log_path
    with open(path, encoding="utf-8", errors="replace") as handle:
        ok, message = verify_lines(handle, settings.signing_secret.get_secret_value())
    print(message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
