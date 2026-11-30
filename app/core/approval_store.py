"""
Open-WARNING store and approval audit trail (Phase 4).

One JSON file per WARNING decision: <dir>/<request_id>.json (mode 0640), created with O_EXCL
(exactly one write per request_id, safe for several workers). Every status transition runs under
one flock and replaces the file atomically (temp file + os.replace). Nothing here influences a
decision: the store only remembers which WARNING VM 2 itself issued, so that it can be approved
later. Command text is NOT stored, only its canonical hash.

Record: request_id, command_sha256, reason_codes, profile_id, policy_sha256, policy_version,
requested_by, created_at, expires_at (epoch seconds), approvable, status (open|approved|expired),
approved_by, approved_at.

Audit: <dir>/audit.jsonl, append-only (O_APPEND + flock + fsync, no symlinks), no secrets.
Actions: warning_created, approval_granted, approval_refused, approval_expired.

Fail-closed: any problem raises ApprovalStoreError; callers then issue NO approval.
"""

import fcntl
import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any

FILE_MODE = 0o640
DIR_MODE = 0o750
ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
RETAIN_SECONDS = 24 * 3600          # expired records are removed after a day
STATUSES = ("open", "approved", "expired")


class ApprovalStoreError(Exception):
    """The store cannot be read or written; the caller must not issue an approval."""


def now() -> int:
    return int(time.time())


def command_hash(tool: str, action: str, target: str, parameters: list[str]) -> str:
    """sha256 over the unambiguous ("length:value") encoding of the normalised command."""
    params_json = json.dumps(list(parameters), ensure_ascii=True, separators=(",", ":"))
    text = "|".join(f"{len(p)}:{p}" for p in ("cmd1", tool, action, target, params_json))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ApprovalStore:
    def __init__(self, directory: Path | str) -> None:
        self.dir = Path(directory)
        self.audit_path = self.dir / "audit.jsonl"
        self.lock_path = self.dir / ".lock"

    # ---------- helpers ----------

    def _ensure(self) -> None:
        try:
            self.dir.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
        except OSError as exc:
            raise ApprovalStoreError("approval_dir_unavailable") from exc

    def _path(self, request_id: str) -> Path:
        if not isinstance(request_id, str) or not ID_RE.fullmatch(request_id):
            raise ApprovalStoreError("bad_request_id")
        return self.dir / f"{request_id}.json"

    def _lock(self) -> int:
        self._ensure()
        try:
            fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, FILE_MODE)
            fcntl.flock(fd, fcntl.LOCK_EX)
            return fd
        except OSError as exc:
            raise ApprovalStoreError("lock_failed") from exc

    def _write_new(self, path: Path, record: dict[str, Any], exclusive: bool) -> None:
        data = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
        if exclusive:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
            fd = os.open(path, flags, FILE_MODE)
            try:
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("incomplete write")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            return
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC | os.O_NOFOLLOW, FILE_MODE)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("incomplete write")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)

    # ---------- records ----------

    def create(self, record: dict[str, Any]) -> None:
        """Write a new open WARNING record. Existing request_id or any I/O problem -> error."""
        path = self._path(record.get("request_id"))
        self._ensure()
        fd = self._lock()
        try:
            self._write_new(path, record, exclusive=True)
        except FileExistsError as exc:
            raise ApprovalStoreError("exists") from exc
        except OSError as exc:
            raise ApprovalStoreError("write_failed") from exc
        finally:
            os.close(fd)

    def discard(self, request_id: str) -> None:
        """Remove a record that was never handed out (best effort)."""
        try:
            self._path(request_id).unlink()
        except (OSError, ApprovalStoreError):
            pass

    def get(self, request_id: str) -> dict[str, Any] | None:
        """The record, or None when it does not exist. Unreadable/corrupt -> error (fail-closed)."""
        path = self._path(request_id)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ApprovalStoreError("read_failed") from exc
        try:
            with os.fdopen(fd, "rb") as handle:
                record = json.loads(handle.read(65536))
        except (OSError, ValueError) as exc:
            raise ApprovalStoreError("corrupt_record") from exc
        if not isinstance(record, dict) or record.get("request_id") != request_id \
                or record.get("status") not in STATUSES:
            raise ApprovalStoreError("corrupt_record")
        return record

    def transition(self, request_id: str, expect: str, new_status: str, **fields: Any) -> dict[str, Any]:
        """Atomic expect -> new_status under the lock. A different current status -> error "conflict"."""
        path = self._path(request_id)
        fd = self._lock()
        try:
            record = self.get(request_id)
            if record is None or record["status"] != expect:
                raise ApprovalStoreError("conflict")
            record = {**record, **fields, "status": new_status}
            try:
                self._write_new(path, record, exclusive=False)
            except OSError as exc:
                raise ApprovalStoreError("write_failed") from exc
            return record
        finally:
            os.close(fd)

    def cleanup(self, current: int | None = None) -> int:
        """Remove records expired for more than a day. Best effort; returns how many were removed."""
        removed = 0
        current = now() if current is None else current
        try:
            names = [n for n in os.listdir(self.dir) if n.endswith(".json") and not n.startswith(".")]
        except OSError:
            return 0
        for name in names:
            try:
                record = self.get(name[:-5])
                if record and current - int(record.get("expires_at", current)) > RETAIN_SECONDS:
                    (self.dir / name).unlink()
                    removed += 1
            except (OSError, ApprovalStoreError, ValueError):
                continue
        return removed

    # ---------- audit ----------

    def audit(self, action: str, actor: str, result: str, **fields: Any) -> None:
        """Append one line. Failure -> ApprovalStoreError (callers decide how to fail closed)."""
        record = {"ts": now(), "action": action, "actor": actor, "result": result}
        record.update({k: v for k, v in fields.items() if v is not None})
        try:
            self._ensure()
            line = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
            fd = os.open(self.audit_path,
                         os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, FILE_MODE)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("incomplete write")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        except (OSError, ApprovalStoreError) as exc:
            raise ApprovalStoreError("audit_failed") from exc
