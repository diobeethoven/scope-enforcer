"""
DRAFT for the 8 tools of intruc.md (nothing is installed, uploaded or activated).

  profile.draft.json   active profile + the new tools, to be uploaded as an inactive version
  ceiling.draft.json   current ceiling + the new tools (installed by root, manually)

A tool is activated (runtime.actions and ceiling) only when it is listed in VERIFIED, i.e.
its flags and arity were checked against --help on VM 1. Until then it stays in
runtime.actions_pending and every request for it is DENY.

Usage (from ~/scope-enforcer):
  venv/bin/python policy_v2/new_tools/build_draft.py
  venv/bin/python policy_v2/new_tools/build_draft.py --preview DIR   # all 8 active, test only
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.core.ceiling import load_ceiling  # noqa: E402
from app.core.policy import ScopePolicy  # noqa: E402
from app.core.policy_store import analyze  # noqa: E402
from app.core.policy_v2 import compile_v2  # noqa: E402

HERE = Path(__file__).resolve().parent
# Copies of the ACTIVE profile and the installed ceiling (taken with sudo on VM 2).
BASE = HERE / "live" / "active.json"
CEILING = HERE / "live" / "ceiling.json"
# Third-party domains: never part of a profile that enables active tools.
EXCLUDED_DOMAINS = {"google.com"}
# Lab domain requested by VM 1. Targets are global: every tool that takes a domain can use it.
LAB_TARGET = {"type": "domain", "value": "lab.shellseek.test", "include_subdomains": True}
# Third-party targets, usable by lookup and diagnostic tools only (needs per-target `tools` support).
DIAGNOSTIC = ["whois", "dig", "nslookup", "host", "ping", "traceroute", "tracepath"]
DIAGNOSTIC_TARGETS = [
    {"type": "domain", "value": "google.com", "include_subdomains": False, "tools": DIAGNOSTIC},
    {"type": "ip", "value": "8.8.8.8", "tools": DIAGNOSTIC},
]

# Add a tool only after checking its --help on VM 1 (tool -> package version in help_new_tools.txt).
# nikto: "-h" is not in its help; the upstream 2.6.0 source (Getopt::Long, no_ignore_case,
# auto_abbrev) reads it as an abbreviation of "-host".
VERSIONS = {"whatweb": "0.5.5-1", "wafw00f": "2.3.1-1", "theharvester": "4.11.1-0parrot3",
            "dnsrecon": "1.2.0-3", "amass": "4.1.0-0parrot1", "subfinder": "2.12.0-0parrot2",
            "nikto": "1:2.6.0-0parrot2", "gobuster": "3.8.2-0parrot4"}
VERIFIED = set(VERSIONS)

WORDLIST = "/usr/share/wordlists/dirb/common.txt"
SOURCES = ["crtsh", "certspotter", "hackertarget", "rapiddns", "otx", "urlscan",
           "duckduckgo", "yahoo", "baidu"]


def flag(technique, arity, category="allow", reason="sesuai usulan serah-terima VM 1", **extra):
    return {"techniques": [technique], "category": category, "reason": reason, "arity": arity,
            "sources": [{"type": "design_decision", "ref": "intruc.md",
                         "note": "draf; belum diverifikasi", "verified": False}], **extra}


def deny(technique, reason):
    return flag(technique, 0, "deny", reason)


def action(target_types, risk, seconds, required=()):
    return {"target_types": target_types, "base_risk": risk, "max_duration_seconds": seconds,
            "required_options": list(required)}


WEB = ["ip", "domain"]  # the schema has no "url" target type

# tool -> (kind, flags, subcommands, action name, action spec). Anything not listed is DENY.
TOOLS = {
    # LOW by the owner's decision (2026-12-08). Accepted risk: both follow redirects by default,
    # possibly to a host outside the scope.
    "whatweb": ("active", {
        "-a": flag("T1592.002", 1, values={"1": "allow", "3": "warning", "4": "deny"}),
        "--follow-redirect=never": flag("T1592.002", 0, reason="redirect tidak diikuti"),
    }, {}, "web_fingerprint", action(WEB, "LOW", 300)),
    "wafw00f": ("active", {
        "--noredirect": flag("T1590.006", 0, reason="redirect tidak diikuti"),
    }, {}, "web_fingerprint", action(WEB, "LOW", 300)),
    "theharvester": ("passive", {
        "-b": flag("T1589.002", 1, values={s: "allow" for s in SOURCES}),
        "-d": flag("T1589.002", "target"),
    }, {}, "osint_harvest", action(["domain"], "LOW", 600, ["-b", "-d"])),
    "dnsrecon": ("active_dns", {
        "-d": flag("T1590.002", "target"),
        "-D": deny("T1590.002", "brute force zona dengan wordlist"),
        "-t": flag("T1590.002", 1, values={"std": "allow", "brt": "deny", "zonewalk": "deny"}),
    }, {}, "dns_enum", action(["domain"], "LOW", 300, ["-d"])),
    "amass": ("mixed", {
        "-d": flag("T1596.001", "target"),
        "-passive": flag("T1596.001", 0),
        "-active": deny("T1596.001", "enumerasi aktif"),
        "-brute": deny("T1596.001", "brute force subdomain"),
    }, {"enum": "allow"}, "subdomain_enum", action(["domain"], "LOW", 600, ["-passive", "-d"])),
    "subfinder": ("passive", {
        "-d": flag("T1596.001", "target"),
        "-all": deny("T1596.001", "semua sumber"),
        "-recursive": deny("T1596.001", "enumerasi rekursif"),
    }, {}, "subdomain_enum", action(["domain"], "LOW", 300, ["-d"])),
    "nikto": ("active", {
        "-h": flag("T1595.002", "target"),
        "-Tuning": deny("T1595.002", "memilih kelas serangan"),
        "-useproxy": deny("T1595.002", "mengalihkan lalu lintas lewat proxy"),
    }, {}, "web_scan", action(WEB, "MEDIUM", 900, ["-h"])),
    "gobuster": ("active", {
        "-u": flag("T1595.003", "target"),
        "-w": flag("T1595.003", 1, values={WORDLIST: "allow"}),
        "-t": flag("T1595.003", 1, numeric={"allow_max": 10, "warning_max": 30}),
    }, {"dir": "allow", "dns": "deny", "vhost": "deny", "fuzz": "deny"},
        "dir_enum", action(WEB, "MEDIUM", 600, ["-w", "-u"])),
}


def build(verified: set[str]) -> tuple[dict, dict]:
    unknown = verified - set(TOOLS)
    if unknown:
        raise SystemExit(f"unknown tool in VERIFIED: {sorted(unknown)}")
    profile = json.loads(BASE.read_text(encoding="utf-8"))
    runtime = profile["runtime"]
    engagement = profile["engagement"]
    engagement["allowed_targets"] = [
        t for t in engagement["allowed_targets"] if t["value"] not in EXCLUDED_DOMAINS] + [LAB_TARGET, *DIAGNOSTIC_TARGETS]
    for name, (kind, flags, subs, action_name, spec) in TOOLS.items():
        tool = {"kind": kind, "arity_verified": name in verified, "flags": flags}
        if subs:
            tool["subcommands"] = {
                sub: {"techniques": flags[next(iter(flags))]["techniques"], "category": category,
                      "reason": "mode yang diizinkan" if category == "allow" else "mode di luar usulan"}
                for sub, category in subs.items()}
        if name in VERSIONS:
            tool["tested_version"] = VERSIONS[name]
            tool["flags"] = {
                key: {**rule, "sources": rule["sources"] + [{
                    "type": "tool_doc", "ref": "policy_v2/new_tools/help_new_tools.txt",
                    "note": "flag dan arity cocok dengan --help; bukan pembenaran keputusan",
                    "verified": True, "supports": "arity"}]}
                for key, rule in flags.items()}
            if name == "nikto":  # not in the help text: cite the source code instead
                tool["flags"]["-h"]["sources"][-1] = {
                    "type": "tool_doc", "supports": "arity", "verified": True,
                    "ref": "https://github.com/sullo/nikto/blob/2.6.0/program/plugins/nikto_core.plugin",
                    "note": "-h = singkatan -host (kode sumber upstream, bukan paket Parrot)"}
        profile["tools"][name] = tool
        runtime["actions_pending"].pop(name, None)
        runtime["actions" if name in verified else "actions_pending"][name] = {action_name: spec}
    profile["meta"].update({
        "policy_version": "2.3.2", "parent_version": "standard-2:2.3.1",
        "created_at": "2026-12-08T00:00:00Z", "created_by": "policy_v2/new_tools/build_draft.py",
        "description": "DRAF: Standar 2 + 8 tool dari intruc.md, tanpa google.com, + lab.shellseek.test, google.com dan 8.8.8.8 (diagnostik). Aktif: "
                       + (", ".join(sorted(verified)) or "belum ada") + ".",
    })

    ceiling = json.loads(CEILING.read_text(encoding="utf-8"))
    compiled = ScopePolicy.model_validate(compile_v2(profile)).model_dump(mode="json")
    for name in sorted(verified):
        ceiling["policy"]["allowed_tools"][name] = compiled["allowed_tools"][name]
    # google.com may already be in the installed ceiling without a restriction: replace it.
    for targets in (ceiling["target_space"], ceiling["policy"]["allowed_targets"]):
        targets[:] = [t for t in targets if t["value"] not in EXCLUDED_DOMAINS]
        targets.extend([LAB_TARGET, *DIAGNOSTIC_TARGETS])
    return profile, ceiling


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--preview", type=Path)
    args = parser.parse_args()
    out = args.preview or HERE
    out.mkdir(parents=True, exist_ok=True)
    profile, ceiling = build(set(TOOLS) if args.preview else VERIFIED)
    raw = (json.dumps(profile, indent=2, ensure_ascii=False) + "\n").encode()
    (out / "profile.draft.json").write_bytes(raw)
    (out / "ceiling.draft.json").write_text(
        json.dumps(ceiling, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    result = analyze(raw, *load_ceiling(out / "ceiling.draft.json"))
    print("check:", result.error_code or "OK", [v.as_dict() for v in result.violations][:5])
    return 1 if result.error_code else 0


if __name__ == "__main__":
    sys.exit(main())
