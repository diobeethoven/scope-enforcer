"""
Builds policy_v2/scope_rules.v2.1.0.candidate.json (CANDIDATE only).

Inputs (read-only):
  policy_v2/scope_rules.v2.0.2.candidate.json  identical copy of the active policy 2.0.2
  policy_v2/linux_basic_rules.json             Dio's basic Linux command data (draft schema)
  policy_v2/arity_batch_a.txt                  --help evidence from VM 1 (flag names only)

Output: policy_v2/scope_rules.v2.1.0.candidate.json. The active scope_rules.v2.json is
never written. Everything in 2.0.2 (six tools, targets, defaults, flags) is copied unchanged.

Rules applied (decisions approved by Dio):
- Follows the v2 schema (meta, engagement, runtime.actions, explicit arity); data constructs
  are converted (takes_value -> arity 1), not the schema bent to fit.
- A flag is compiled ONLY if it appears in the --help evidence of the installed tool;
  anything else is absent, hence DENY (unknown flag).
- Free-text flag values stay DENY (defaults.unknown_value = deny); only explicit
  values / numeric / pattern rules can allow a value.
- engagement.allowed_targets is copied from 2.0.2; engagement_example is never used.

Usage:  venv/bin/python policy_v2/build_candidate_2_1_0.py
"""

import copy
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE / "scope_rules.v2.0.2.candidate.json"
LINUX = HERE / "linux_basic_rules.json"
EVIDENCE = HERE / "arity_batch_a.txt"
OUT = HERE / "scope_rules.v2.1.0.candidate.json"

IFACE = r"^[A-Za-z][A-Za-z0-9._-]{0,14}$"
FSTYPE = r"^[A-Za-z0-9_]{1,32}$"
IFACE_KEYWORDS = ["up", "down", "mtu", "netmask", "broadcast", "promisc", "-promisc", "allmulti",
                  "hw", "txqueuelen", "metric", "pointopoint", "arp", "add", "del", "tunnel"]


def load_evidence() -> tuple[dict[str, set[str] | None], dict[str, str]]:
    """tool -> set of flags found in its installed --help/man (None = not installed), tool -> version."""
    text = EVIDENCE.read_text(encoding="utf-8")
    flags: dict[str, set[str] | None] = {}
    versions: dict[str, str] = {}
    for section in re.split(r"\n={20,}\n", text)[1:]:
        name = section.strip().splitlines()[0].split()[1]
        if "NOT INSTALLED" in section.strip().splitlines()[0]:
            flags[name] = None
            continue
        match = re.search(r"flags found in help\+man:\n(.*?)\n--- raw", section, re.S)
        flags[name] = set(match.group(1).split()) if match else set()
        version = re.search(r"^version:\s*(.*?)\s*(\(flag:.*)?$", section, re.M)
        if version:
            versions[name] = version.group(1).strip()
    return flags, versions


def flag(techniques, category, reason, source, arity=0, **extra):
    return {"techniques": techniques, "category": category, "reason": reason, "source": source,
            "arity": arity, **extra}


def convert_flags(tool: dict, evidence: set[str]) -> tuple[dict, list[str]]:
    """Linux data flags -> v2 flags; returns (flags, dropped_because_not_in_help)."""
    out, dropped = {}, []
    for name, rule in tool.get("flags", {}).items():
        if name not in evidence:
            dropped.append(name)
            continue
        new = {k: v for k, v in rule.items() if k not in ("takes_value",)}
        new["arity"] = 1 if rule.get("takes_value") else 0
        out[name] = new
    return out, dropped


def make_tool(kind, techniques, reason, source, flags, version, extra=None):
    tool = {"kind": kind, "arity_verified": True,
            "default": {"techniques": techniques, "category": "allow", "reason": reason, "source": source},
            "flags": flags, "tested_version": version}
    tool.update(extra or {})
    return tool


def simple_flags(spec, techniques, source, evidence, tool):
    """spec: {flag: (reason, arity)} -> flags, verifying every flag against the help evidence."""
    out = {}
    for name, (reason, arity) in spec.items():
        if name not in evidence:
            raise SystemExit(f"{tool} {name}: not in --help evidence; refusing to compile it")
        out[name] = flag(techniques, "allow", reason, source, arity)
    return out


def tier_a(evidence, versions):
    """Read-only local tools (scope local, action local_info). Flags only from the evidence."""
    tools, actions = {}, {}
    gnu = "https://www.gnu.org/software/coreutils/manual/html_node/"
    procps = "https://man7.org/linux/man-pages/"

    def add(name, kind, techniques, reason, source, spec, extra_flags=None, action_extra=None, duration=10):
        flags = simple_flags(spec, techniques, source, evidence[name], name)
        flags.update(extra_flags or {})
        for fname in flags:
            if fname not in evidence[name]:
                raise SystemExit(f"{name} {fname}: not in --help evidence")
        tools[name] = make_tool(kind, techniques, reason, source, flags, versions[name])
        actions[name] = {"local_info": {"target_types": ["local"], "base_risk": "LOW",
                                        "max_duration_seconds": duration, **(action_extra or {})}}

    show = "hanya menampilkan informasi"
    add("pwd", "local", ["T1082"], "menampilkan direktori kerja", gnu + "pwd-invocation.html", {
        "-L": (show, 0), "--logical": (show, 0), "-P": (show, 0), "--physical": (show, 0),
        "--help": (show, 0), "--version": (show, 0)})
    add("whoami", "local", ["T1033"], "menampilkan nama pengguna efektif", gnu + "whoami-invocation.html", {
        "--help": (show, 0), "--version": (show, 0)})
    add("id", "local", ["T1033"], "menampilkan identitas pengguna sendiri", gnu + "id-invocation.html", {
        "-a": (show, 0), "-Z": (show, 0), "--context": (show, 0), "-g": (show, 0), "--group": (show, 0),
        "-G": (show, 0), "--groups": (show, 0), "-n": (show, 0), "--name": (show, 0), "-r": (show, 0),
        "--real": (show, 0), "-u": (show, 0), "--user": (show, 0), "-z": (show, 0), "--zero": (show, 0),
        "--help": (show, 0), "--version": (show, 0)})
    deny_src = gnu + "date-invocation.html"
    add("date", "local", ["T1082"], "menampilkan tanggal dan waktu sistem", deny_src, {
        "-u": (show, 0), "--utc": (show, 0), "--universal": (show, 0), "-R": (show, 0),
        "--rfc-email": (show, 0), "--resolution": (show, 0), "-I": (show, 0), "--iso-8601": (show, 0),
        "--debug": (show, 0), "--help": (show, 0), "--version": (show, 0)},
        extra_flags={
            "-s": flag(["T1082"], "deny", "mengubah waktu sistem", deny_src, 1),
            "--set": flag(["T1082"], "deny", "mengubah waktu sistem", deny_src, 1),
            "-f": flag(["T1082"], "deny", "membaca berkas tanggal", deny_src, 1),
            "--file": flag(["T1082"], "deny", "membaca berkas tanggal", deny_src, 1),
            "-r": flag(["T1082"], "deny", "membaca waktu modifikasi berkas", deny_src, 1),
            "--reference": flag(["T1082"], "deny", "membaca waktu modifikasi berkas", deny_src, 1),
            "-d": flag(["T1082"], "deny", "nilai teks bebas tidak dapat divalidasi", deny_src, 1),
            "--date": flag(["T1082"], "deny", "nilai teks bebas tidak dapat divalidasi", deny_src, 1)},
        action_extra={"max_positional": 1,
                      "positional": {"pattern": r"^\+[A-Za-z0-9%_:./,-]{0,60}$", "category": "allow",
                                     "reason": "hanya format keluaran yang diawali +; posisional lain dapat mengatur waktu"}})
    add("uptime", "local", ["T1082"], "menampilkan lama sistem berjalan", procps + "uptime.1.html", {
        "-p": (show, 0), "--pretty": (show, 0), "-s": (show, 0), "--since": (show, 0),
        "-h": (show, 0), "--help": (show, 0), "-V": (show, 0), "--version": (show, 0)})
    add("uname", "local", ["T1082"], "menampilkan informasi sistem", gnu + "uname-invocation.html", {
        "-a": (show, 0), "--all": (show, 0), "-s": (show, 0), "--kernel-name": (show, 0),
        "-n": (show, 0), "--nodename": (show, 0), "-r": (show, 0), "--kernel-release": (show, 0),
        "-v": (show, 0), "--kernel-version": (show, 0), "-m": (show, 0), "--machine": (show, 0),
        "-p": (show, 0), "--processor": (show, 0), "-i": (show, 0), "--hardware-platform": (show, 0),
        "-o": (show, 0), "--operating-system": (show, 0), "--help": (show, 0), "--version": (show, 0)})
    df_src = gnu + "df-invocation.html"
    add("df", "local", ["T1082"], "menampilkan penggunaan ruang disk", df_src, {
        "-a": (show, 0), "--all": (show, 0), "-h": (show, 0), "--human-readable": (show, 0),
        "-H": (show, 0), "--si": (show, 0), "-i": (show, 0), "--inodes": (show, 0), "-k": (show, 0),
        "-l": (show, 0), "--local": (show, 0), "-P": (show, 0), "--portability": (show, 0),
        "-T": (show, 0), "--print-type": (show, 0), "-v": (show, 0), "--total": (show, 0),
        "--sync": (show, 0), "--no-sync": (show, 0), "--help": (show, 0), "--version": (show, 0)},
        extra_flags={name: flag(["T1082"], "allow", "membatasi tipe sistem berkas; nilai hanya nama tipe",
                                df_src, 1, pattern=FSTYPE)
                     for name in ("-t", "--type", "-x", "--exclude-type")})
    free_src = procps + "free.1.html"
    add("free", "local", ["T1082"], "menampilkan penggunaan memori", free_src, {
        "-b": (show, 0), "--bytes": (show, 0), "--kilo": (show, 0), "--mega": (show, 0),
        "--giga": (show, 0), "--tera": (show, 0), "--peta": (show, 0), "-k": (show, 0),
        "--kibi": (show, 0), "-m": (show, 0), "--mebi": (show, 0), "-g": (show, 0), "--gibi": (show, 0),
        "--tebi": (show, 0), "--pebi": (show, 0), "-h": (show, 0), "--human": (show, 0),
        "--si": (show, 0), "-l": (show, 0), "--lohi": (show, 0), "-L": (show, 0), "--line": (show, 0),
        "-t": (show, 0), "--total": (show, 0), "-v": (show, 0), "--committed": (show, 0),
        "-w": (show, 0), "--wide": (show, 0), "--help": (show, 0), "-V": (show, 0),
        "--version": (show, 0)},
        extra_flags={
            **{n: flag(["T1082"], "allow", "mengulang tampilan tiap N detik", free_src, 1,
                       numeric={"allow_max": 60, "warning_max": 3600}) for n in ("-s", "--seconds")},
            **{n: flag(["T1082"], "allow", "mengulang tampilan N kali lalu berhenti", free_src, 1,
                       numeric={"allow_max": 10, "warning_max": 100}) for n in ("-c", "--count")}},
        action_extra={"companion_rules": [
            {"option": opt, "any_of": ["-c", "--count"], "category": "warning",
             "reason": "berjalan terus-menerus tanpa -c yang membatasi"} for opt in ("-s", "--seconds")]},
        duration=60)
    return tools, actions


def build() -> dict:
    base = json.loads(BASE.read_text(encoding="utf-8"))
    data = copy.deepcopy(base)
    linux = json.loads(LINUX.read_text(encoding="utf-8"))["tools"]
    evidence, versions = load_evidence()

    data["meta"]["policy_version"] = "2.1.0"

    # ATT&CK discovery techniques used by the local tools (all discovery-only).
    for tid, name in (("T1033", "System Owner/User Discovery"), ("T1049", "System Network Connections Discovery"),
                      ("T1057", "Process Discovery"), ("T1082", "System Information Discovery")):
        data["technique_catalog"][tid] = {"name": name, "scope_status": "in_scope", "tactics": ["discovery"]}

    new_tools: dict[str, dict] = {}
    new_actions: dict[str, dict] = {}
    report: dict[str, list[str]] = {}

    def from_linux(name, action, target_types, duration, flag_patches=None, action_extra=None,
                   tool_extra=None, drop=()):
        src = linux[name]
        flags, dropped = convert_flags(src, evidence[name])
        for fname in drop:
            flags.pop(fname, None)
        flags.update(flag_patches or {})
        report[name] = dropped
        tool = make_tool(src["kind"], src["default"]["techniques"], src["default"]["reason"], src["default"]["source"],
                         flags, versions[name], tool_extra)
        tool["default"]["category"] = src["default"]["category"]
        new_tools[name] = tool
        new_actions[name] = {action: {"target_types": target_types, "base_risk": "LOW",
                                      "max_duration_seconds": duration, **(action_extra or {})}}

    # ping: -I only interface names; one of -c / -w required.
    from_linux("ping", "connectivity_check", ["ip", "domain"], 150,
               flag_patches={"-I": flag(["T1595.001"], "allow",
                                        "memilih antarmuka sumber; hanya nama antarmuka (alamat IP dilarang: spoofing sumber)",
                                        linux["ping"]["flags"]["-I"]["source"], 1, pattern=IFACE)},
               action_extra={"required_any_of": [["-c", "-w"]]})
    from_linux("ip", "local_info", ["local"], 10,
               tool_extra={"objects": linux["ip"]["objects"],
                           "object_args": {"dev": {"arity": 1, "pattern": IFACE}, "up": {"arity": 0}},
                           "object_args_allowed": ["dev", "up"]})
    new_tools["ip"]["default"]["category"] = "deny"
    from_linux("ss", "local_info", ["local"], 10,
               action_extra={"bundled_flags": True, "max_positional": 12,
                             "positional": {"pattern": r"^[A-Za-z0-9._:/-]{1,64}$", "category": "warning",
                                            "reason": "ekspresi filter posisional belum diatur; perlu ditinjau"}})
    from_linux("hostname", "local_info", ["local"], 10)
    iface_positional = {"pattern": IFACE, "category": "allow", "deny_values": IFACE_KEYWORDS,
                        "reason": "satu nama antarmuka; kata kunci pengubah dilarang"}
    from_linux("ifconfig", "local_info", ["local"], 10,
               action_extra={"max_positional": 1, "positional": iface_positional})
    from_linux("arp", "local_info", ["local"], 10,
               flag_patches={"-i": flag(["T1018"], "allow", "memilih antarmuka; hanya nama antarmuka",
                                        linux["arp"]["flags"]["-i"]["source"], 1, pattern=IFACE)})
    from_linux("netstat", "local_info", ["local"], 10)
    from_linux("route", "local_info", ["local"], 10)

    # tcpdump: always denied (no flags compiled, no evidence needed).
    src = linux["tcpdump"]
    new_tools["tcpdump"] = {"kind": "sniffing", "arity_verified": False, "always_deny": True,
                            "default": {"techniques": src["default"]["techniques"], "category": "deny",
                                        "reason": src["default"]["reason"], "source": src["default"]["source"]},
                            "flags": {}}
    new_actions["tcpdump"] = {"packet_capture": {"target_types": ["local"], "base_risk": "HIGH",
                                                 "max_duration_seconds": 10}}

    tier_tools, tier_actions = tier_a(evidence, versions)
    new_tools.update(tier_tools)
    new_actions.update(tier_actions)

    # tracepath is NOT installed on the lab host (no evidence): keep it pending (not compiled => DENY).
    flags, _ = convert_flags(linux["tracepath"], set(linux["tracepath"]["flags"]))
    data["tools"]["tracepath"] = {
        "kind": "active", "installed": False, "arity_verified": False,
        "default": {**linux["tracepath"]["default"]}, "flags": flags}
    data["runtime"]["actions_pending"]["tracepath"] = {
        "trace_path": {"target_types": ["ip", "domain"], "base_risk": "LOW", "max_duration_seconds": 60}}

    for name in new_tools:
        if name in data["tools"]:
            raise SystemExit(f"{name} already exists in 2.0.2; refusing to overwrite")
        data["tools"][name] = new_tools[name]
    for name, actions in new_actions.items():
        data["runtime"]["actions"][name] = actions

    data["_build_report_dropped_not_in_help"] = report  # removed below, kept for printing only
    return data


def main() -> int:
    data = build()
    report = data.pop("_build_report_dropped_not_in_help")
    OUT.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT.name}")
    for tool, dropped in report.items():
        if dropped:
            print(f"  flags in data but NOT in installed --help (DENY): {tool}: {' '.join(dropped)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
