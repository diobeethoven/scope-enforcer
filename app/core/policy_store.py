"""
Policy store: versioned, immutable policy profiles with ONE active pointer.

Layout (under data_dir/policies):
  versions/<profile_id>/<version>.json        immutable, mode 0440, exactly the uploaded bytes
  versions/<profile_id>/<version>.meta.json   written by the server: sha256, created_at, created_by, size
  archive/ , trash/                           same layout; files are moved, never rewritten
  active.json                                 the single active pointer (atomic replace, under flock)
  .lock                                       serialises every mutation
  ../audit/history.jsonl                      append-only audit trail (one line per operation)

Rules: a version file is never overwritten; there is no way to activate two versions at once;
activation first loads and verifies the new policy COMPLETELY (hash, strict schema, ceiling,
compile) and only then swaps the pointer; any failure leaves the old pointer untouched.
Everything fails closed: callers that cannot load the active profile deny every request.

CLI (no HTTP, no secrets):  python -m app.core.policy_store init
"""

import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from app.core.ceiling import (
    Ceiling,
    CeilingError,
    Violation,
    check_patterns,
    check_within,
    load_ceiling,
)
from app.core.policy import ScopePolicy
from app.core.policy_file import (
    PolicyFile,
    PolicyFileError,
    collect_patterns,
    coverage_report,
    parse_json_strict,
    validate_document,
)
from app.core.policy_v2 import compile_v2

PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
VERSION_RE = re.compile(r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$")
ACTOR_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,64}$")
DEFAULT_ACTOR = "laravel-admin"
AREAS = ("versions", "archive", "trash")
DEFAULT_MAX_UPLOAD = 2 * 1024 * 1024
MAX_AUDIT_PAGE = 200
FILE_MODE = 0o440
DIR_MODE = 0o750
AUDIT_MODE = 0o640


class StoreError(Exception):
    """An operation was refused or failed. `code` is stable; `status` is the HTTP status."""

    def __init__(self, code: str, status: int, detail: str, extra: dict[str, Any] | None = None) -> None:
        super().__init__(code)
        self.code, self.status, self.detail, self.extra = code, status, detail, extra or {}


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def clean_actor(value: Any) -> str:
    return value if isinstance(value, str) and ACTOR_RE.fullmatch(value) else DEFAULT_ACTOR


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@dataclass
class Analysis:
    sha256: str
    size: int
    ok: bool = False
    error_code: str | None = None
    errors: list[str] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    doc: PolicyFile | None = None
    policy: ScopePolicy | None = None
    coverage: dict[str, Any] | None = None


@dataclass(frozen=True)
class Loaded:
    profile_id: str
    version: str
    sha256: str
    policy: ScopePolicy
    doc: PolicyFile
    coverage: dict[str, Any]


def analyze(raw: bytes, ceiling: Ceiling, cpolicy: ScopePolicy, *, for_store: bool = True) -> Analysis:
    """Full acceptance check of a policy document (no I/O, never raises)."""
    result = Analysis(sha256=sha256_hex(raw), size=len(raw))
    try:
        data = parse_json_strict(raw)
        # Regexes first, on the raw text: nothing uploaded is compiled before it is allow-listed.
        pattern_violations = check_patterns(collect_patterns(data), ceiling)
        if pattern_violations:
            result.error_code, result.violations = "ceiling", pattern_violations
            return result
        result.doc = validate_document(data, for_store=for_store)
        result.policy = ScopePolicy.model_validate(compile_v2(data))
        result.coverage = coverage_report(result.doc)
    except PolicyFileError as exc:
        result.error_code, result.errors = exc.code, exc.errors
        return result
    except (ValueError, KeyError, TypeError, ValidationError, RecursionError):
        result.error_code, result.errors = "compile", ["kebijakan tidak dapat dikompilasi"]
        return result
    violations = check_within(result.policy, ceiling, cpolicy)
    if violations:
        result.error_code, result.violations = "ceiling", violations
        return result
    result.ok = True
    return result


def diff_policies(old: ScopePolicy | None, new: ScopePolicy, limit: int = 200) -> dict[str, Any]:
    """Readable summary of what changes when `new` replaces `old` (display only)."""
    changes: list[dict[str, Any]] = []
    old_tools = old.allowed_tools if old else {}
    for name in sorted(set(old_tools) | set(new.allowed_tools)):
        if name not in old_tools:
            changes.append({"path": f"tools.{name}", "change": "added"})
            continue
        if name not in new.allowed_tools:
            changes.append({"path": f"tools.{name}", "change": "removed"})
            continue
        for pname in sorted(set(old_tools[name].profiles) | set(new.allowed_tools[name].profiles)):
            po = old_tools[name].profiles.get(pname)
            pn = new.allowed_tools[name].profiles.get(pname)
            if po is None or pn is None:
                changes.append({"path": f"tools.{name}.{pname}", "change": "added" if po is None else "removed"})
                continue
            for flag in sorted(set(po.options) | set(pn.options)):
                a, b = po.options.get(flag), pn.options.get(flag)
                if a != b:
                    changes.append({
                        "path": f"tools.{name}.{pname}.{flag}",
                        "change": "added" if a is None else "removed" if b is None else "changed",
                        "old": a.model_dump(mode="json", exclude_defaults=True, exclude={"reason"}) if a else None,
                        "new": b.model_dump(mode="json", exclude_defaults=True, exclude={"reason"}) if b else None,
                    })
    return {"changes": changes[:limit], "total_changes": len(changes), "truncated": len(changes) > limit}


class PolicyStore:
    def __init__(self, data_dir: Path | str, ceiling_path: Path | str, max_upload: int = DEFAULT_MAX_UPLOAD) -> None:
        self.root = Path(data_dir)
        self.ceiling_path = Path(ceiling_path)
        self.max_upload = max_upload
        self.policies = self.root / "policies"
        self.pointer_path = self.policies / "active.json"
        self.lock_path = self.policies / ".lock"
        self.audit_path = self.root / "audit" / "history.jsonl"
        self._ceiling_cache: tuple[tuple, tuple[Ceiling, ScopePolicy]] | None = None

    # ---------- paths ----------

    @staticmethod
    def check_ids(profile_id: Any, version: Any) -> None:
        if not (isinstance(profile_id, str) and PROFILE_RE.fullmatch(profile_id)
                and isinstance(version, str) and VERSION_RE.fullmatch(version)):
            raise StoreError("bad_request", 400, "profile_id atau version tidak valid.")

    def path(self, area: str, profile_id: str, version: str, suffix: str = ".json") -> Path:
        self.check_ids(profile_id, version)
        return self.policies / area / profile_id / f"{version}{suffix}"

    def ensure_dirs(self) -> None:
        # Create the parents explicitly: mkdir(parents=True, mode=...) applies the mode to the leaf only.
        for parent in (self.root, self.policies):
            parent.mkdir(exist_ok=True, mode=DIR_MODE)
        for area in AREAS:
            (self.policies / area).mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
        self.audit_path.parent.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)

    def _lock(self):
        self.ensure_dirs()
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o640)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    @staticmethod
    def _unlock(fd: int) -> None:
        os.close(fd)

    # ---------- ceiling ----------

    def ceiling(self) -> tuple[Ceiling, ScopePolicy]:
        try:
            st = self.ceiling_path.stat()
            sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError as exc:
            raise StoreError("ceiling_unavailable", 503, "Ceiling tidak tersedia.") from exc
        if self._ceiling_cache is None or self._ceiling_cache[0] != sig:
            try:
                self._ceiling_cache = (sig, load_ceiling(self.ceiling_path))
            except CeilingError as exc:
                self._ceiling_cache = None
                raise StoreError("ceiling_unavailable", 503, "Ceiling tidak valid.") from exc
        return self._ceiling_cache[1]

    # ---------- audit ----------

    def audit(self, action: str, actor: str, result: str, **fields: Any) -> None:
        record = {"ts": now_iso(), "action": action, "actor": clean_actor(actor), "result": result}
        record.update({k: v for k, v in fields.items() if v is not None})
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
            line = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
            fd = os.open(self.audit_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                         AUDIT_MODE)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("audit write incomplete")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        except Exception as exc:
            raise StoreError("audit_failed", 500, "Audit tidak dapat ditulis; operasi dibatalkan.") from exc

    def audit_records(self) -> list[dict[str, Any]]:
        try:
            lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []
        records = []
        for line in lines:
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
        return records

    def audit_page(self, limit: int = 50, before: int | None = None) -> dict[str, Any]:
        limit = max(1, min(limit, MAX_AUDIT_PAGE))
        records = self.audit_records()
        end = len(records) if before is None else max(0, min(before, len(records)))
        start = max(0, end - limit)
        return {"entries": [{"seq": i, **records[i]} for i in range(end - 1, start - 1, -1)],
                "next_before": start if start > 0 else None}

    def ever_active(self) -> set[tuple[str, str]]:
        return {(r.get("profile_id"), r.get("version")) for r in self.audit_records()
                if r.get("action") in ("activate", "rollback", "init_activate") and r.get("result") == "ok"}

    # ---------- pointer ----------

    def read_pointer(self) -> dict[str, Any] | None:
        """The active pointer, None if it does not exist. Raises StoreError if it is unreadable."""
        try:
            raw = self.pointer_path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StoreError("pointer_unreadable", 503, "Penunjuk aktif tidak dapat dibaca.") from exc
        try:
            data = parse_json_strict(raw)
            keys = {"profile_id", "version", "sha256", "activated_by", "activated_at", "reason"}
            if set(data) != keys or not all(isinstance(data[k], str) for k in keys):
                raise ValueError
            self.check_ids(data["profile_id"], data["version"])
            if not re.fullmatch(r"[0-9a-f]{64}", data["sha256"]):
                raise ValueError
            return data
        except (PolicyFileError, ValueError, StoreError) as exc:
            raise StoreError("pointer_invalid", 503, "Penunjuk aktif rusak.") from exc

    def _write_pointer(self, data: dict[str, Any]) -> None:
        tmp = self.policies / f".active.{secrets.token_hex(6)}.tmp"
        payload = (json.dumps(data, ensure_ascii=True, indent=2) + "\n").encode("ascii")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o640)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.pointer_path)
        dir_fd = os.open(self.policies, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    # ---------- loading ----------

    def find_area(self, profile_id: str, version: str) -> str | None:
        for area in AREAS:
            if self.path(area, profile_id, version).exists():
                return area
        return None

    def load_verified(self, profile_id: str, version: str, area: str = "versions") -> Loaded:
        """Read a stored version and verify it COMPLETELY. Any problem raises StoreError."""
        path = self.path(area, profile_id, version)
        try:
            raw = path.read_bytes()
            meta = json.loads(self.path(area, profile_id, version, ".meta.json").read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise StoreError("version_missing", 404, "Versi tidak ditemukan.") from exc
        except (OSError, ValueError) as exc:
            raise StoreError("version_unreadable", 503, "Versi tidak dapat dibaca.") from exc
        digest = sha256_hex(raw)
        if len(raw) > self.max_upload or meta.get("sha256") != digest:
            raise StoreError("hash_mismatch", 503, "Hash berkas versi tidak cocok.")
        ceiling, cpolicy = self.ceiling()
        analysis = analyze(raw, ceiling, cpolicy)
        if not analysis.ok or analysis.doc is None or analysis.policy is None:
            raise StoreError(analysis.error_code or "invalid", 503, "Versi tersimpan tidak lolos verifikasi.")
        if analysis.doc.meta.profile_id != profile_id or analysis.doc.meta.policy_version != version:
            raise StoreError("meta_mismatch", 503, "Metadata berkas tidak cocok dengan lokasinya.")
        policy = analysis.policy.model_copy(update={"profile_id": profile_id})
        return Loaded(profile_id, version, digest, policy, analysis.doc, analysis.coverage or {})

    # ---------- operations ----------

    def _record(self, area: str, profile_id: str, version: str) -> dict[str, Any]:
        meta = json.loads(self.path(area, profile_id, version, ".meta.json").read_text(encoding="utf-8"))
        pointer = None
        try:
            pointer = self.read_pointer()
        except StoreError:
            pass
        active = bool(pointer and (pointer["profile_id"], pointer["version"]) == (profile_id, version)
                      and area == "versions")
        state = "archived" if area == "archive" else "trashed" if area == "trash" else ("active" if active else "inactive")
        return {"profile_id": profile_id, "version": version, "state": state,
                "ever_active": (profile_id, version) in self.ever_active(), **meta}

    def list_versions(self, profile_id: str | None = None, state: str | None = None) -> list[dict[str, Any]]:
        out = []
        for area in AREAS:
            base = self.policies / area
            if not base.is_dir():
                continue
            for pdir in sorted(base.iterdir()):
                if not pdir.is_dir() or not PROFILE_RE.fullmatch(pdir.name):
                    continue
                if profile_id and pdir.name != profile_id:
                    continue
                for f in sorted(pdir.glob("*.json")):
                    if f.name.endswith(".meta.json") or not VERSION_RE.fullmatch(f.stem):
                        continue
                    try:
                        out.append(self._record(area, pdir.name, f.stem))
                    except (OSError, ValueError):
                        out.append({"profile_id": pdir.name, "version": f.stem, "state": "unreadable"})
        if state:
            out = [r for r in out if r["state"] == state]
        return out

    def get_version(self, profile_id: str, version: str) -> dict[str, Any]:
        area = self.find_area(profile_id, version)
        if area is None:
            raise StoreError("not_found", 404, "Versi tidak ditemukan.")
        loaded = self.load_verified(profile_id, version, area)
        document = json.loads(self.path(area, profile_id, version).read_text(encoding="utf-8"))
        return {**self._record(area, profile_id, version), "document": document,
                "coverage": loaded.coverage, "ceiling_ok": True}

    def validate(self, raw: bytes, actor: str) -> dict[str, Any]:
        if len(raw) > self.max_upload:
            raise StoreError("payload_too_large", 413, "Ukuran unggahan melebihi batas.")
        ceiling, cpolicy = self.ceiling()
        a = analyze(raw, ceiling, cpolicy)
        diff = None
        if a.ok and a.policy is not None:
            try:
                pointer = self.read_pointer()
                active = self.load_verified(pointer["profile_id"], pointer["version"]).policy if pointer else None
            except StoreError:
                active = None
            diff = diff_policies(active, a.policy)
        self.audit("validate", actor, "ok" if a.ok else "rejected", sha256=a.sha256,
                   profile_id=a.doc.meta.profile_id if a.doc else None,
                   version=a.doc.meta.policy_version if a.doc else None,
                   code=a.error_code)
        return {"ok": a.ok, "sha256": a.sha256, "size": a.size, "error": a.error_code, "errors": a.errors,
                "ceiling_violations": [v.as_dict() for v in a.violations], "coverage": a.coverage,
                "diff_vs_active": diff}

    def upload(self, raw: bytes, actor: str) -> dict[str, Any]:
        actor = clean_actor(actor)
        if len(raw) > self.max_upload:
            self.audit("upload_rejected", actor, "rejected", sha256=sha256_hex(raw), code="payload_too_large")
            raise StoreError("payload_too_large", 413, "Ukuran unggahan melebihi batas.")
        ceiling, cpolicy = self.ceiling()
        a = analyze(raw, ceiling, cpolicy)
        if not a.ok or a.doc is None:
            self.audit("upload_rejected", actor, "rejected", sha256=a.sha256, code=a.error_code,
                       profile_id=a.doc.meta.profile_id if a.doc else None)
            raise StoreError("rejected", 422, "Unggahan ditolak.",
                             {"reason": a.error_code, "errors": a.errors,
                              "ceiling_violations": [v.as_dict() for v in a.violations]})
        profile_id, version = a.doc.meta.profile_id or "", a.doc.meta.policy_version
        self.check_ids(profile_id, version)
        fd = self._lock()
        try:
            if self.find_area(profile_id, version) is not None:
                self.audit("upload_rejected", actor, "rejected", sha256=a.sha256, profile_id=profile_id,
                           version=version, code="version_exists")
                raise StoreError("version_exists", 409, "Versi sudah ada; versi bersifat immutable.")
            target = self.path("versions", profile_id, version)
            target.parent.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
            meta = {"sha256": a.sha256, "size": a.size, "created_at": now_iso(), "created_by": actor}
            meta_path = self.path("versions", profile_id, version, ".meta.json")
            created: list[Path] = []
            try:
                for path, payload in ((target, raw), (meta_path, (json.dumps(meta, indent=2) + "\n").encode())):
                    f = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, FILE_MODE)
                    created.append(path)
                    try:
                        os.write(f, payload)
                        os.fsync(f)
                    finally:
                        os.close(f)
                self.audit("upload", actor, "ok", sha256=a.sha256, profile_id=profile_id, version=version)
            except Exception as exc:
                for path in created:           # we created these a moment ago; leave nothing half-written
                    path.unlink(missing_ok=True)
                if isinstance(exc, StoreError):
                    raise
                raise StoreError("store_write_failed", 500, "Versi gagal disimpan.") from exc
        finally:
            self._unlock(fd)
        return {"profile_id": profile_id, "version": version, "state": "inactive", **meta,
                "coverage": a.coverage}

    def activate(self, profile_id: str, version: str, actor: str, reason: str,
                 expected_active: dict[str, str] | None) -> dict[str, Any]:
        actor = clean_actor(actor)
        self.check_ids(profile_id, version)
        fd = self._lock()
        try:
            def refuse(status: int, code: str, detail: str, **extra: Any) -> StoreError:
                self.audit("activate_rejected", actor, "rejected", profile_id=profile_id, version=version,
                           code=code, reason=reason[:200])
                return StoreError(code, status, detail, extra)

            area = self.find_area(profile_id, version)
            if area is None:
                raise refuse(404, "not_found", "Versi tidak ditemukan.")
            if area != "versions":
                raise refuse(409, "not_activatable", "Versi diarsipkan atau dihapus; tidak dapat diaktifkan.")
            try:
                loaded = self.load_verified(profile_id, version)
            except StoreError as exc:
                raise refuse(422, "verification_failed", "Verifikasi versi gagal; versi aktif tidak berubah.",
                             reason=exc.code) from exc
            try:
                current = self.read_pointer()
            except StoreError:
                current = None                       # a broken pointer can be replaced
            current_id = {"profile_id": current["profile_id"], "version": current["version"]} if current else None
            if expected_active != current_id:
                raise refuse(409, "active_changed", "Versi aktif sudah berubah.", active=current_id)
            if current_id == {"profile_id": profile_id, "version": version}:
                raise refuse(409, "already_active", "Versi ini sudah aktif.")
            kind = "rollback" if (profile_id, version) in self.ever_active() else "activate"
            pointer = {"profile_id": profile_id, "version": version, "sha256": loaded.sha256,
                       "activated_by": actor, "activated_at": now_iso(), "reason": reason[:200]}
            self.audit(kind, actor, "ok", profile_id=profile_id, version=version, sha256=loaded.sha256,
                       previous=current_id, reason=reason[:200])
            try:
                self._write_pointer(pointer)
            except Exception as exc:
                self.audit("activate_failed", actor, "error", profile_id=profile_id, version=version)
                raise StoreError("pointer_write_failed", 500, "Penunjuk aktif gagal ditulis.") from exc
            return {**pointer, "action": kind}
        finally:
            self._unlock(fd)

    def _move(self, action: str, src_areas: tuple[str, ...], dst: str, profile_id: str, version: str,
              actor: str, *, never_active: bool) -> dict[str, Any]:
        actor = clean_actor(actor)
        self.check_ids(profile_id, version)
        fd = self._lock()
        try:
            area = next((a for a in src_areas if self.path(a, profile_id, version).exists()), None)
            if area is None:
                raise StoreError("not_found", 404, "Versi tidak ditemukan atau sudah dipindahkan.")
            try:
                pointer = self.read_pointer()
            except StoreError:
                pointer = None
            if pointer and (pointer["profile_id"], pointer["version"]) == (profile_id, version):
                self.audit(f"{action}_rejected", actor, "rejected", profile_id=profile_id, version=version,
                           code="is_active")
                raise StoreError("is_active", 409, "Versi aktif tidak boleh diarsipkan atau dihapus.")
            if never_active and (profile_id, version) in self.ever_active():
                self.audit(f"{action}_rejected", actor, "rejected", profile_id=profile_id, version=version,
                           code="was_active")
                raise StoreError("was_active", 409, "Hanya versi yang tidak pernah aktif yang dapat dihapus.")
            meta = json.loads(self.path(area, profile_id, version, ".meta.json").read_text(encoding="utf-8"))
            self.audit(action, actor, "ok", profile_id=profile_id, version=version, sha256=meta.get("sha256"))
            (self.policies / dst / profile_id).mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
            for suffix in (".json", ".meta.json"):
                shutil.move(self.path(area, profile_id, version, suffix), self.path(dst, profile_id, version, suffix))
            return {"profile_id": profile_id, "version": version, "state": "archived" if dst == "archive" else "trashed"}
        finally:
            self._unlock(fd)

    def archive(self, profile_id: str, version: str, actor: str) -> dict[str, Any]:
        return self._move("archive", ("versions",), "archive", profile_id, version, actor, never_active=False)

    def trash(self, profile_id: str, version: str, actor: str) -> dict[str, Any]:
        return self._move("trash", ("versions", "archive"), "trash", profile_id, version, actor, never_active=True)

    def dry_run(self, profile_id: str, version: str, command: dict[str, Any], actor: str) -> dict[str, Any]:
        """Evaluate one command against ANY stored (non-trashed) version. No authorization is issued."""
        from app.services.decision_engine import evaluate

        actor = clean_actor(actor)
        area = next((a for a in ("versions", "archive") if self.path(a, profile_id, version).exists()), None)
        if area is None:
            raise StoreError("not_found", 404, "Versi tidak ditemukan.")
        loaded = self.load_verified(profile_id, version, area)
        request = {
            "request_id": "DRYRUN-" + secrets.token_hex(6),
            "tool": command.get("tool"), "action": command.get("action"), "target": command.get("target"),
            "parameters": command.get("parameters"), "requested_by": "admin-dry-run",
        }
        response = evaluate(request, loaded.policy).response
        self.audit("dry_run", actor, "ok", profile_id=profile_id, version=version, sha256=loaded.sha256,
                   decision=response.decision.value,
                   tool=request["tool"] if isinstance(request["tool"], str) else None,
                   target=request["target"] if isinstance(request["target"], str) else None)
        return {"dry_run": True, "decision": response.decision.value, "risk_level": response.risk_level.value,
                "reasons": response.reasons,
                "reason_details": [d.model_dump() for d in response.reason_details],
                "checks": [c.model_dump() for c in response.checks],
                "validation": response.validation.model_dump(), "policy_version": response.policy_version,
                "profile_id": profile_id, "policy_sha256": loaded.sha256}

    def import_initial(self, files: list[Path], active_profile: str, actor: str = "cli-init") -> list[str]:
        """Import profile files (skipping ones already stored) and write the first pointer if none exists."""
        report = []
        for path in files:
            try:
                info = self.upload(path.read_bytes(), actor)
                report.append(f"imported {info['profile_id']} {info['version']} sha256={info['sha256'][:12]}")
            except StoreError as exc:
                if exc.code != "version_exists":
                    raise
                report.append(f"already stored: {path.name}")
        if self.read_pointer_or_none() is None:
            candidates = [r for r in self.list_versions(active_profile, "inactive")]
            if not candidates:
                raise StoreError("not_found", 404, f"Tidak ada versi untuk profil {active_profile}.")
            chosen = sorted(candidates, key=lambda r: tuple(int(x) for x in r["version"].split(".")))[-1]
            fd = self._lock()
            try:
                loaded = self.load_verified(chosen["profile_id"], chosen["version"])
                pointer = {"profile_id": loaded.profile_id, "version": loaded.version, "sha256": loaded.sha256,
                           "activated_by": actor, "activated_at": now_iso(), "reason": "initial import"}
                self.audit("init_activate", actor, "ok", profile_id=loaded.profile_id, version=loaded.version,
                           sha256=loaded.sha256)
                self._write_pointer(pointer)
            finally:
                self._unlock(fd)
            report.append(f"active pointer -> {loaded.profile_id} {loaded.version}")
        else:
            report.append("active pointer already exists (unchanged)")
        return report

    def read_pointer_or_none(self) -> dict[str, Any] | None:
        try:
            return self.read_pointer()
        except StoreError:
            return {"broken": True}


def _cli(argv: list[str]) -> int:
    """init: import the candidate profiles and write the initial pointer. No HTTP, no secrets."""
    import argparse

    here = Path(__file__).resolve().parents[2] / "policy_v2"
    parser = argparse.ArgumentParser(prog="python -m app.core.policy_store")
    sub = parser.add_subparsers(dest="cmd", required=True)
    init = sub.add_parser("init", help="import Standard 1 and 2 and write the initial active pointer")
    init.add_argument("--data-dir", default=os.environ.get("POLICY_DATA_DIR", "/var/lib/scope-enforcer"))
    init.add_argument("--ceiling", default=os.environ.get("CEILING_PATH", str(Path("app/storage/ceiling.json"))))
    init.add_argument("--standard-1", default=str(here / "profiles" / "standard-1.json"))
    init.add_argument("--standard-2", default=str(here / "profiles" / "standard-2.json"))
    args = parser.parse_args(argv)
    store = PolicyStore(args.data_dir, args.ceiling)
    try:
        for line in store.import_initial([Path(args.standard_2), Path(args.standard_1)], "standard-2"):
            print(line)
    except StoreError as exc:
        print(f"ERROR {exc.code}: {exc.detail} {exc.extra.get('reason', '')}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
