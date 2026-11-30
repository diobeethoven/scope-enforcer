"""
Builds the CANDIDATE profile files and the ceiling (nothing is installed anywhere):

  policy_v2/profiles/standard-2.json   the tested policy 2.1.0 (decisions unchanged) + store metadata,
                                       explicit_deny_tools and structured sources
  policy_v2/profiles/standard-1.json   Standard 2, tightened (intensity only; never looser)
  policy_v2/ceiling.json               upper bound derived from Standard 2 (installed by root, manually)
  policy_v2/policy.schema.json         JSON Schema generated from app/core/policy_file.py

Sources are NEVER invented: only what can be proven from local files is `verified: true`
(flag exists in policy_v2/arity_batch_a.txt; arity in policy_v2/arity_verification_vm1.md).
Everything else (URLs and ATT&CK ids from the original data, all numeric thresholds) is
recorded as unverified for the researcher to complete.

Usage (from ~/scope-enforcer):  venv/bin/python policy_v2/build_profiles.py
"""

import copy
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.core.ceiling import FORBIDDEN_TOOLS, build_ceiling, check_within, load_ceiling  # noqa: E402
from app.core.policy import ScopePolicy  # noqa: E402
from app.core.policy_file import collect_patterns, json_schema, validate_document  # noqa: E402
from app.core.policy_v2 import compile_v2  # noqa: E402

HERE = ROOT / "policy_v2"
CANDIDATE = HERE / "scope_rules.v2.1.0.candidate.json"
EVIDENCE_HELP = HERE / "arity_batch_a.txt"
EVIDENCE_ARITY = HERE / "arity_verification_vm1.md"
OUT = HERE / "profiles"
CREATED_AT = "2026-11-29T12:00:00Z"   # fixed so the files are reproducible
TARGET_SPACE = [{"type": "ip", "value": "192.0.2.1"}, {"type": "ip", "value": "10.99.99.1"}]

EXPLICIT_DENY = {
    "rm": "menghapus berkas; di luar footprinting dan scanning.",
    "mv": "memindahkan atau menimpa berkas; di luar footprinting dan scanning.",
    "cp": "menyalin atau menimpa berkas; di luar footprinting dan scanning.",
    "chmod": "mengubah izin berkas; di luar footprinting dan scanning.",
    "kill": "menghentikan proses; di luar footprinting dan scanning.",
    "sudo": "menjalankan perintah dengan hak lebih tinggi; tidak pernah diizinkan.",
    "bash": "shell bebas; tidak pernah diizinkan.",
    "sh": "shell bebas; tidak pernah diizinkan.",
    "curl": "mengirim atau mengunduh data ke host lain; di luar scope dan dapat dipakai untuk eksfiltrasi.",
    "wget": "mengunduh berkas dari host lain; di luar scope.",
}


def help_evidence() -> tuple[dict[str, set[str] | None], dict[str, str]]:
    flags: dict[str, set[str] | None] = {}
    versions: dict[str, str] = {}
    for section in re.split(r"\n={20,}\n", EVIDENCE_HELP.read_text(encoding="utf-8"))[1:]:
        name = section.strip().splitlines()[0].split()[1]
        if "NOT INSTALLED" in section.strip().splitlines()[0]:
            flags[name] = None
            continue
        match = re.search(r"flags found in help\+man:\n(.*?)\n--- raw", section, re.S)
        flags[name] = set(match.group(1).split()) if match else set()
        version = re.search(r"^version:\s*(.*?)\s*(\(flag:.*)?$", section, re.M)
        versions[name] = version.group(1).strip() if version else ""
    return flags, versions


def arity_evidence() -> dict[str, set[str]]:
    """tool -> flags whose arity was verified (confident) in the VM 1 --help review."""
    out: dict[str, set[str]] = {}
    tool = None
    for line in EVIDENCE_ARITY.read_text(encoding="utf-8").splitlines():
        header = re.match(r"^## (\S+) ", line)
        if header:
            tool = header.group(1)
            out[tool] = set()
        confident = re.match(r"^- \*\*arity [01][^*]*\(confident[^*]*\):\*\*(.*)$", line) \
            or re.match(r"^- \*\*arity 1, separate token[^*]*:\*\*(.*)$", line)
        if tool and confident:
            out[tool] |= set(confident.group(1).split())
    return out


def sources_for(tool: str, flag: str, rule: dict, helpflags, versions, arityflags) -> list[dict]:
    out = []
    if rule.get("source"):
        out.append({"type": "tool_doc", "ref": rule["source"],
                    "note": "URL dari data awal; belum diverifikasi dari berkas lokal", "verified": False})
    if helpflags.get(tool) and flag in helpflags[tool]:
        out.append({"type": "tool_doc", "ref": "policy_v2/arity_batch_a.txt",
                    "note": f"flag ada pada --help {tool} ({versions.get(tool, '')}); bukti keberadaan flag, bukan pembenaran keputusan",
                    "verified": True, "supports": "existence"})
    elif flag in arityflags.get(tool, set()):
        out.append({"type": "tool_doc", "ref": "policy_v2/arity_verification_vm1.md",
                    "note": f"arity terverifikasi dari --help/man {tool} di VM 1; bukan pembenaran keputusan",
                    "verified": True, "supports": "arity"})
    for tid in rule.get("techniques", []):
        out.append({"type": "mitre_attack", "ref": tid,
                    "note": "ID dari data awal tim; belum diverifikasi terhadap ATT&CK", "verified": False})
    if any(k in rule for k in ("numeric", "values", "port_list", "pattern")):
        out.append({"type": "design_decision", "ref": "ambang nilai",
                    "note": "batas atau himpunan nilai ditetapkan tim; belum ada rujukan terverifikasi", "verified": False})
    return out[:8]


def standard_2() -> dict:
    data = json.loads(CANDIDATE.read_text(encoding="utf-8"))
    helpflags, versions = help_evidence()
    arityflags = arity_evidence()
    for tool in data["runtime"]["actions"]:
        for flag, rule in data["tools"][tool].get("flags", {}).items():
            rule["sources"] = sources_for(tool, flag, rule, helpflags, versions, arityflags)
    data["meta"].update({
        "profile_id": "standard-2", "schema_version": 1, "created_at": CREATED_AT,
        "created_by": "policy_v2/build_profiles.py",
        "description": "Standar 2: kebijakan yang sudah teruji (kandidat 2.1.0). Keputusan tidak berubah; "
                       "ditambah metadata versi, tool yang ditolak eksplisit, dan sumber aturan terstruktur.",
    })
    data["explicit_deny_tools"] = {
        name: {"reason": reason, "sources": [{"type": "design_decision", "ref": "keputusan desain tim (Fase 3)",
                                              "note": "dikunci juga di ceiling; belum ada rujukan eksternal",
                                              "verified": False}]}
        for name, reason in EXPLICIT_DENY.items()
    }
    return data


def standard_1(std2: dict) -> dict:
    data = copy.deepcopy(std2)
    data["meta"].update({
        "profile_id": "standard-1", "policy_version": "1.0.0", "parent_version": "standard-2:2.1.0",
        "description": "Standar 1: Standar 2 yang diperketat. Hanya intensitas yang berbeda (jumlah port, timing, "
                       "-A, script nmap); himpunan tool, target, DNS, dan Linux dasar sama.",
    })
    flags = data["tools"]["nmap"]["flags"]
    note = {"type": "design_decision", "ref": "ambang Standar 1",
            "note": "angka kandidat; dasar yang akan diperiksa: dokumentasi nmap (default 1000 port, -F 100 port). "
                    "Belum terverifikasi dari berkas lokal.", "verified": False}

    def tighten(flag: str) -> None:
        sources = [s for s in flags[flag].get("sources", []) if s["ref"] != "ambang Standar 1"]
        flags[flag]["sources"] = (sources + [note])[:8]

    flags["-p"]["port_list"] = {"max_ports": 100, "warning_max_ports": 1000}
    tighten("-p")
    flags["-T"]["values"] = {"0": "allow", "1": "allow", "2": "allow", "3": "warning", "4": "warning",
                             "5": "deny", "paranoid": "allow", "sneaky": "allow", "polite": "allow",
                             "normal": "warning", "aggressive": "warning", "insane": "deny"}
    tighten("-T")
    flags["-A"]["category"] = "deny"
    tighten("-A")
    flags["--script"]["values"] = {"banner": "allow", "http-title": "allow", "version": "warning",
                                   "http-headers": "warning", "ssl-cert": "warning", "default": "deny",
                                   "safe": "deny", "discovery": "deny", "malware": "deny", "vuln": "deny",
                                   "exploit": "deny", "brute": "deny", "dos": "deny", "intrusive": "deny",
                                   "fuzzer": "deny", "auth": "deny"}
    tighten("--script")
    return data


def compiled(data: dict) -> ScopePolicy:
    return ScopePolicy.model_validate(compile_v2(data))


def main() -> int:
    OUT.mkdir(exist_ok=True)
    std2 = standard_2()
    std1 = standard_1(std2)
    for name, data in (("standard-2", std2), ("standard-1", std1)):
        validate_document(data, for_store=True)
        (OUT / f"{name}.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    p2 = compiled(std2)
    ceiling = build_ceiling(
        p2, collect_patterns(std2), TARGET_SPACE,
        "Ceiling milik root: batas atas semua profil, diturunkan dari Standar 2 (kebijakan teruji 2.1.0). "
        "Tidak dapat diubah lewat API.")
    (HERE / "ceiling.json").write_text(json.dumps(ceiling, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (HERE / "policy.schema.json").write_text(json.dumps(json_schema(), indent=2) + "\n", encoding="utf-8")
    c, cpolicy = load_ceiling(HERE / "ceiling.json")
    for name, data in (("standard-2", std2), ("standard-1", std1)):
        violations = check_within(compiled(data), c, cpolicy)
        print(f"{name}: within ceiling = {not violations}", [v.code for v in violations][:5])
    print("wrote profiles/standard-1.json, profiles/standard-2.json, ceiling.json, policy.schema.json")
    assert set(FORBIDDEN_TOOLS) >= set(EXPLICIT_DENY)
    return 0


if __name__ == "__main__":
    sys.exit(main())
