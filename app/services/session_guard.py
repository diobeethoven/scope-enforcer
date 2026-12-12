"""
Session Guard (opsional, SESSION_RULES_ENABLED=true).

Menilai perintah dalam konteks perintah sebelumnya dari `requested_by` yang sama, dalam jendela
geser SESSION_WINDOW_SECONDS. Hanya bisa MEMPERKETAT keputusan, tidak pernah melonggarkan:

- lebih dari SESSION_MAX_REQUESTS permintaan          -> DENY
- request_id yang sama dipakai lagi setelah ALLOW      -> DENY
- ALLOW setelah SESSION_MAX_DENIALS penolakan          -> WARNING
- ALLOW ke target ke-(SESSION_MAX_TARGETS + 1) dst.   -> WARNING

Batasan: state ada di memori (hilang saat restart, tidak dibagi antar worker), dan
`requested_by` diisi oleh ShellSeek tanpa bisa diverifikasi VM 2. Fail-closed.
"""

import threading
import time
from collections import deque
from dataclasses import dataclass, replace
from typing import Any

from app.core.config import get_settings
from app.schemas.response_schema import Decision
from app.services.decision_engine import DecisionOutcome, tighten

RATE_REASON = "session: terlalu banyak permintaan dalam satu jendela."
REPLAY_REASON = "session: request_id sudah pernah dipakai."
DENIALS_REASON = "session: berulang kali ditolak; memerlukan persetujuan manusia."
SPREAD_REASON = "session: terlalu banyak target; memerlukan persetujuan manusia."
ERROR_REASON = "session: aturan sesi tidak dapat diperiksa; ditolak (fail-closed)."

MAX_SESSIONS = 1000
OTHER = "\0other"


@dataclass(frozen=True)
class _Event:
    at: float
    decision: Decision
    request_id: str
    target: str | None


class SessionGuard:
    def __init__(self, window: float, max_requests: int, max_denials: int, max_targets: int,
                 clock=time.monotonic) -> None:
        self.window, self.max_requests = window, max_requests
        self.max_denials, self.max_targets = max_denials, max_targets
        self.clock = clock
        self._lock = threading.Lock()
        self._sessions: dict[str, deque[_Event]] = {}

    def _events(self, key: str, now: float) -> deque:
        if key not in self._sessions and len(self._sessions) >= MAX_SESSIONS:
            for name in [n for n, q in self._sessions.items() if not q or now - q[-1].at >= self.window]:
                del self._sessions[name]
            if len(self._sessions) >= MAX_SESSIONS:
                key = OTHER  # memori terbatas: label baru berbagi satu sesi (lebih ketat)
        # maxlen menjaga memori; cukup besar untuk semua ambang (masing-masing <= 1000).
        events = self._sessions.setdefault(key, deque(maxlen=2000))
        while events and now - events[0].at >= self.window:
            events.popleft()
        return events

    def apply(self, outcome: DecisionOutcome, requested_by: str) -> DecisionOutcome:
        response = outcome.response
        target = outcome.command.normalized_target if outcome.command is not None else None
        with self._lock:
            now = self.clock()
            events = self._events(requested_by, now)
            allowed = [e for e in events if e.decision == Decision.ALLOW]
            if len(events) >= self.max_requests:
                response = tighten(response, Decision.DENY, "SESSION_RATE_LIMITED", RATE_REASON)
            elif response.decision == Decision.ALLOW:
                targets = {e.target for e in events if e.decision != Decision.DENY}
                if any(e.request_id == response.request_id for e in allowed):
                    response = tighten(response, Decision.DENY, "SESSION_REQUEST_REPLAYED", REPLAY_REASON)
                elif sum(e.decision == Decision.DENY for e in events) >= self.max_denials:
                    response = tighten(response, Decision.WARNING, "SESSION_REPEATED_DENIALS", DENIALS_REASON)
                elif target not in targets and len(targets) >= self.max_targets:
                    response = tighten(response, Decision.WARNING, "SESSION_TARGET_SPREAD", SPREAD_REASON)
            events.append(_Event(now, response.decision, response.request_id, target))
        return replace(outcome, response=response)


_guard: SessionGuard | None = None
_guard_lock = threading.Lock()


def reset() -> None:
    global _guard
    _guard = None


def _requester(data: Any) -> str:
    value = data.get("requested_by") if isinstance(data, dict) else None
    return value[:64] if isinstance(value, str) else "UNKNOWN"


def apply_session_rules(outcome: DecisionOutcome, data: Any) -> DecisionOutcome:
    """Titik masuk publik. Off -> outcome apa adanya. Error -> DENY."""
    global _guard
    try:
        settings = get_settings()
        if not getattr(settings, "session_rules_enabled", False):
            return outcome
        with _guard_lock:
            if _guard is None:
                _guard = SessionGuard(settings.session_window_seconds, settings.session_max_requests,
                                      settings.session_max_denials, settings.session_max_targets)
        return _guard.apply(outcome, _requester(data))
    except Exception:
        return replace(outcome, response=tighten(
            outcome.response, Decision.DENY, "SESSION_UNVERIFIABLE", ERROR_REASON))
