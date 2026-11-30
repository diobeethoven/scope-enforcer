"""
Builds policy_v2/local_target_vectors.json: test vectors for the `local` target sentinel (Phase 2) for the
VM 1 verifier. Decisions come from the real engine run against candidate policy 2.1.0; canonical strings and
signatures come from app/core/signing.py with a DUMMY secret and a fixed clock.

Usage (dev tree): venv/bin/python policy_v2/build_local_vectors.py
Never reads .env, never uses a production secret, never touches the network.
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Dummy values only. Set BEFORE importing the app; the .env file is switched off below.
os.environ["API_SECRET"] = "vector-dummy-api-secret-not-for-production-aaaaaaaa"
os.environ["SIGNING_SECRET"] = "vector-dummy-signing-secret-not-for-production-bbbbbbbb"

from app.core import config  # noqa: E402

config.Settings.model_config["env_file"] = None

from app.core import signing  # noqa: E402
from app.core.policy import load_policy  # noqa: E402
from app.services.decision_engine import evaluate  # noqa: E402

CANDIDATE = ROOT / "policy_v2" / "scope_rules.v2.1.0.candidate.json"
OUT = ROOT / "policy_v2" / "local_target_vectors.json"

DUMMY_SIGNING_SECRET = os.environ["SIGNING_SECRET"]
ISSUED_AT = 1_700_000_000
TTL = 60
POLICY_VERSION = "2.1.0"
PROFILE_ID = "standard-2"
POLICY_SHA256 = "0123456789abcdef" * 4  # fixed dummy hash, not a real policy hash

# (label, tool, action, target, parameters)
CASES = [
    ("local_info no parameters", "pwd", "local_info", "local", []),
    ("local_info whoami", "whoami", "local_info", "local", []),
    ("local_info hostname", "hostname", "local_info", "local", []),
    ("local_info date", "date", "local_info", "local", []),
    ("local_info uptime", "uptime", "local_info", "local", []),
    ("local_info uname with flag", "uname", "local_info", "local", ["-a"]),
    ("local_info df with flag", "df", "local_info", "local", ["-h"]),
    ("local_info free with flag", "free", "local_info", "local", ["-m"]),
    ("local_info ip subcommand", "ip", "local_info", "local", ["addr"]),
    ("local_info ss bundled flags", "ss", "local_info", "local", ["-tuln"]),
    ("local_info unknown flag", "pwd", "local_info", "local", ["--bogus"]),
    ("packet_capture is always denied", "tcpdump", "packet_capture", "local", []),
    ("connectivity_check lab address", "ping", "connectivity_check", "10.99.99.1", ["-c", "3"]),
    ("connectivity_check does not take the sentinel", "ping", "connectivity_check", "local", ["-c", "3"]),
    ("network action does not take the sentinel (nmap)", "nmap", "service_detection", "local", ["-sV", "-p", "80"]),
    ("network action does not take the sentinel (whois)", "whois", "domain_lookup", "local", []),
    ("local action refuses a network target (lab)", "pwd", "local_info", "10.99.99.1", []),
    ("local action refuses a network target (doc)", "whoami", "local_info", "192.0.2.1", []),
    ("sentinel is exact lowercase: LOCAL", "pwd", "local_info", "LOCAL", []),
    ("sentinel is exact lowercase: Local", "pwd", "local_info", "Local", []),
    ("localhost is not the sentinel", "pwd", "local_info", "localhost", []),
    ("trailing dot is not the sentinel", "pwd", "local_info", "local.", []),
]


def build_case(index: int, label: str, tool: str, action: str, target: str, params: list[str]) -> dict:
    request = {"request_id": f"LV{index:02d}", "tool": tool, "action": action, "target": target,
               "parameters": params, "requested_by": "vector"}
    response = evaluate(dict(request), POLICY).response
    case = {
        "label": label,
        "request": request,
        "expected": {
            "decision": response.decision.value,
            "risk_level": response.risk_level.value,
            "execution_allowed": response.execution_allowed,
            "reason_codes": [d.code for d in response.reason_details],
        },
    }
    if response.decision.value == "ALLOW":
        expires_at = ISSUED_AT + TTL
        args = (request["request_id"], tool, action, target, params, POLICY_VERSION)
        v1 = signing.canonical_string(*args, ISSUED_AT, expires_at)
        v2 = signing.canonical_string_v2(*args, PROFILE_ID, POLICY_SHA256, ISSUED_AT, expires_at)
        case["authorization"] = {
            "issued_at": ISSUED_AT,
            "expires_at": expires_at,
            "v1": {"canonical": v1, "signature": signing._sign(v1, DUMMY_SIGNING_SECRET)},
            "v2": {"canonical": v2, "signature": signing._sign(v2, DUMMY_SIGNING_SECRET),
                   "profile_id": PROFILE_ID, "policy_sha256": POLICY_SHA256},
        }
    return case


POLICY = load_policy(CANDIDATE)


def main() -> None:
    cases = [build_case(i + 1, *c) for i, c in enumerate(CASES)]
    doc = {
        "_note": ("Test vectors for the `local` target sentinel. DUMMY secret, fixed clock, candidate policy 2.1.0. "
                  "`local` is signed as an ordinary target string; the signature format is unchanged."),
        "dummy_signing_secret": DUMMY_SIGNING_SECRET,
        "policy_version": POLICY_VERSION,
        "cases": cases,
    }
    OUT.write_text(json.dumps(doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    for c in cases:
        print(f"{c['expected']['decision']:8} {c['expected']['risk_level']:6} {c['label']}")
    print(f"written: {OUT.relative_to(ROOT)} ({len(cases)} cases)")


if __name__ == "__main__":
    main()
