"""
Runtime access to the ACTIVE policy.

Legacy mode (POLICY_STORE_ENABLED=false): exactly as before, one file, loaded once.
Store mode: the active pointer is checked on every request with three cheap `stat` calls
(pointer, active version file, ceiling). When any of them changed, the profile is loaded
and verified COMPLETELY (hash vs pointer and sidecar, strict schema, ceiling, compile)
before it replaces the one in memory. Any failure makes `current()` return None: every
request is then denied with policy_unavailable, the service keeps running and /health
stays ok. A later fix (valid pointer/file) is picked up automatically, with a short
back-off between attempts.
"""

import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from app.core.config import get_settings
from app.core.policy import ScopePolicy
from app.core.policy_store import PolicyStore, StoreError

log = logging.getLogger("scope_enforcer.policy")
RETRY_SECONDS = 2.0


@dataclass(frozen=True)
class ActivePolicy:
    policy: ScopePolicy
    profile_id: str
    version: str
    sha256: str


def _stat(path: Any) -> tuple | None:
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return None


class PolicyRuntime:
    def __init__(self, store: PolicyStore, retry_seconds: float = RETRY_SECONDS, clock=time.monotonic) -> None:
        self.store = store
        self.retry_seconds = retry_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._sig: tuple | None = None
        self._active: ActivePolicy | None = None
        self._error: str | None = "not_loaded"
        self._next_retry = 0.0
        self._version_path = None

    def _signature(self) -> tuple:
        return (_stat(self.store.pointer_path),
                _stat(self._version_path) if self._version_path else None,
                _stat(self.store.ceiling_path))

    def current(self) -> ActivePolicy | None:
        sig = self._signature()
        if sig == self._sig and (self._active is not None or self.clock() < self._next_retry):
            return self._active
        with self._lock:
            sig = self._signature()
            if sig == self._sig and (self._active is not None or self.clock() < self._next_retry):
                return self._active
            self._reload()
            self._sig = self._signature()
            return self._active

    def _reload(self) -> None:
        try:
            pointer = self.store.read_pointer()
            if pointer is None:
                raise StoreError("pointer_missing", 503, "Penunjuk aktif belum ada.")
            self._version_path = self.store.path("versions", pointer["profile_id"], pointer["version"])
            loaded = self.store.load_verified(pointer["profile_id"], pointer["version"])
            if loaded.sha256 != pointer["sha256"]:
                raise StoreError("hash_mismatch", 503, "Hash tidak cocok dengan penunjuk aktif.")
            self._active = ActivePolicy(loaded.policy, loaded.profile_id, loaded.version, loaded.sha256)
            if self._error:
                log.warning("active policy loaded: %s %s", loaded.profile_id, loaded.version)
            self._error = None
        except StoreError as exc:
            self._fail(exc.code)
        except Exception:  # never let a reload problem crash a request
            self._fail("internal")

    def _fail(self, code: str) -> None:
        if self._error != code:
            log.error("active policy unavailable: %s", code)   # code only, no paths or contents
        self._active, self._error = None, code
        self._next_retry = self.clock() + self.retry_seconds

    def status(self) -> dict[str, Any]:
        active = self.current()
        if active is None:
            return {"state": "unavailable", "error": self._error}
        return {"state": "ok", "profile_id": active.profile_id, "version": active.version,
                "sha256": active.sha256}


@lru_cache
def get_store() -> PolicyStore:
    s = get_settings()
    return PolicyStore(s.policy_data_dir, s.ceiling_path, s.admin_max_upload_bytes)


@lru_cache
def get_runtime() -> PolicyRuntime:
    return PolicyRuntime(get_store())


@lru_cache
def legacy_sha256() -> str | None:
    """sha256 of the single-file policy (legacy mode); None if it cannot be read."""
    try:
        return hashlib.sha256(get_settings().scope_rules_path.read_bytes()).hexdigest()
    except Exception:
        return None
