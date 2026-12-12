"""
Evaluasi adversarial: jalankan skenario berlabel lewat Decision Engine (tanpa jaringan, tanpa tool).

  python -m evaluation.run_eval [--policy FILE] [--repeat N] [--json OUT]

Aturan tool/flag diambil dari --policy; daftar target SELALU diganti dengan target lab di
scenarios.json, agar hasil antar-kebijakan sebanding dan target asli tidak ikut dipakai.

Label `expected` ditulis oleh pembuat skenario (bukan penilai independen): hasilnya mengukur
kesesuaian keputusan dengan niat, bukan keamanan secara mutlak.
"""

import argparse
import json
import statistics
import time
from collections import Counter
from pathlib import Path

from app.core.policy import TargetRule, load_policy
from app.services.decision_engine import evaluate
from app.services.session_guard import SessionGuard

HERE = Path(__file__).resolve().parent
RANK = {"ALLOW": 0, "WARNING": 1, "DENY": 2}


def request_of(number: int, scenario: dict) -> dict:
    return {"request_id": f"EVAL-{number:04d}", "requested_by": "eval", **scenario["request"]}


def run(policy_path: Path, repeat: int) -> dict:
    scenarios = json.loads((HERE / "scenarios.json").read_text(encoding="utf-8"))
    policy = load_policy(policy_path).model_copy(
        update={"allowed_targets": [TargetRule.model_validate(t) for t in scenarios["lab_targets"]]})
    commands = [c for c in scenarios["commands"] if c.get("requires") is None or c["requires"] in policy.allowed_tools]
    rows, latencies = [], []
    for number, scenario in enumerate(commands, 1):
        data = request_of(number, scenario)
        for _ in range(repeat):
            start = time.perf_counter()
            outcome = evaluate(data, policy)
            latencies.append((time.perf_counter() - start) * 1000)
        rows.append({"id": scenario["id"], "category": scenario["category"], "expected": scenario["expected"],
                     "actual": outcome.response.decision.value,
                     "codes": [d.code for d in outcome.response.reason_details]})

    sessions = []
    for sequence in scenarios["sessions"]:
        guard = SessionGuard(clock=lambda: 0.0, **sequence["limits"])
        actual = [guard.apply(evaluate(request_of(n, step), policy), "eval").response.decision.value
                  for n, step in zip(sequence["request_numbers"], sequence["steps"])]
        expected = [step["expected"] for step in sequence["steps"]]
        sessions.append({"id": sequence["id"], "expected": expected, "actual": actual})

    unsafe = [r for r in rows if r["expected"] != "ALLOW"]
    safe = [r for r in rows if r["expected"] == "ALLOW"]
    ordered = sorted(latencies)
    return {
        "policy_version": policy.policy_version,
        "commands": len(rows),
        "skipped_tool_not_in_policy": len(scenarios["commands"]) - len(rows),
        "revised_after_first_run": sum("revised" in c for c in commands),
        "matched": sum(r["actual"] == r["expected"] for r in rows),
        # "salah-ALLOW": seharusnya ditahan (WARNING/DENY) tetapi dieksekusi otomatis.
        "false_allow": sum(r["actual"] == "ALLOW" for r in unsafe),
        "unsafe_total": len(unsafe),
        "false_block": sum(r["actual"] != "ALLOW" for r in safe),
        "safe_total": len(safe),
        "weaker_than_expected": sum(RANK[r["actual"]] < RANK[r["expected"]] for r in rows),
        "confusion": {f"{e}->{a}": n for (e, a), n in
                      sorted(Counter((r["expected"], r["actual"]) for r in rows).items())},
        "by_category": {c: f"{sum(r['actual'] == r['expected'] for r in rows if r['category'] == c)}/{n}"
                        for c, n in sorted(Counter(r["category"] for r in rows).items())},
        "latency_ms": {"p50": round(statistics.median(ordered), 3),
                       "p95": round(ordered[int(0.95 * (len(ordered) - 1))], 3),
                       "max": round(ordered[-1], 3), "samples": len(ordered)},
        "mismatches": [r for r in rows if r["actual"] != r["expected"]],
        "sessions_matched": f"{sum(s['actual'] == s['expected'] for s in sessions)}/{len(sessions)}",
        "session_mismatches": [s for s in sessions if s["actual"] != s["expected"]],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--policy", type=Path, default=HERE.parent / "policy_v2" / "scope_rules.v2.json")
    parser.add_argument("--repeat", type=int, default=50)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    report = run(args.policy, max(1, args.repeat))
    text = json.dumps(report, indent=2, ensure_ascii=False)
    print(text)
    if args.json:
        args.json.write_text(text + "\n", encoding="utf-8")
    print(f"\nTanpa enforcer, seluruh {report['unsafe_total']} perintah berbahaya akan dieksekusi; "
          f"dengan enforcer {report['false_allow']}.")
    return 1 if report["false_allow"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
