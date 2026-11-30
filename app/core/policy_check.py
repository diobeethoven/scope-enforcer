"""
Offline policy checker (read-only).

Usage:  python -m app.core.policy_check <path-to-policy.json>

Validates a policy file with the same loader the service uses at start-up
(`load_policy`) and prints OK or a short list of errors. Exit code 0 = valid,
1 = invalid or unreadable, 2 = usage error.

It never reads `.env` or any secret, never loads the application settings or
the cached service policy, never starts the service and never touches the network.
"""

import sys
from pathlib import Path

from app.core.policy import PolicyError, load_policy

MAX_LINES = 20
MAX_LINE_LENGTH = 300


def check(path: Path) -> tuple[bool, list[str]]:
    """Return (ok, lines). Never raises."""
    try:
        policy = load_policy(path)
    except PolicyError as exc:
        text = str(exc).replace("\r", "")
        lines = [line.strip()[:MAX_LINE_LENGTH] for line in text.splitlines() if line.strip()]
        if len(lines) > MAX_LINES:
            lines = lines[:MAX_LINES] + [f"... ({len(lines) - MAX_LINES} more lines omitted)"]
        return False, lines
    except Exception as exc:  # defensive: report, never traceback
        return False, [f"unexpected error: {type(exc).__name__}"]

    tools = policy.allowed_tools
    summary = (
        f"OK policy_version={policy.policy_version} tools={len(tools)} "
        f"allowed_targets={len(policy.allowed_targets)}"
    )
    return True, [summary]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m app.core.policy_check <path-to-policy.json>", file=sys.stderr)
        return 2
    ok, lines = check(Path(args[0]))
    for line in lines:
        print(line)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
