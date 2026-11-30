"""
Builds PROPOSED policy data (a reviewable diff) from policy_v2/scope_rules.v2.json.

Read-only with respect to the real policy: the output goes to
policy_v2/proposed/scope_rules.v2.proposed.json. Nothing is applied; the
administrator reviews the diff and decides.

Run:  venv/bin/python policy_v2/proposed/make_proposal.py
Idempotent: running it again produces the same file.

Rules implemented here (see docs / backend v2 decisions):
  3  read-file / write-file flags -> deny on ALL active tools
  5  nmap -p limits 1000 (allow) / 5000 (warning)
  9  action table: whois (domain, ip); nmap service_detection (ip, cidr) + port_scan
  13 flags that send traffic to an address other than the target, zone transfer -> deny
  15 nmap flags missing from `nmap --help` on VM 1 (7.95) -> deny until verified
  2  defaults.unknown_value = deny (free-text values are never accepted)
Decided by the administrator (unchanged): `nslookup -d2` allow, `nmap --exclude` allow.
"""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "scope_rules.v2.json"
OUT = HERE / "scope_rules.v2.proposed.json"

WRITE_FILE = "menulis ke berkas; dilarang pada semua tool aktif (keputusan 3)."
READ_FILE = "membaca data/target/konfigurasi dari berkas yang isinya tidak dapat diperiksa; dilarang (keputusan 3)."
REDIRECT = "mengarahkan trafik ke alamat selain target (di luar scope); dilarang (keputusan 13)."
UNVERIFIED = "flag tidak muncul di --help versi terpasang di VM 1 (nmap 7.95); DENY sampai diverifikasi (keputusan 15)."

# tool -> flags that WRITE files
WRITE_FLAGS = {
    "nmap": ["--script-updatedb"],
    "dnsrecon": ["-j", "-x", "-c", "--db", "--xml", "--csv", "--json"],
    "dnsenum": ["-o", "--output", "--subfile", "-u"],
    "amass": ["-o", "-json"],
    "theHarvester": ["-f"],
    "masscan": ["-oX", "-oJ", "-oL", "-oB", "-oG", "--append-output", "--pcap"],
    "naabu": ["-o"],
    "amap": ["-o"],
    "dmitry": ["-o"],
    "dnsmap": ["-r", "-c"],
    "gobuster": ["-o", "--output"],
    "p0f": ["-o"],
}

# tool -> flags that READ files (targets, keys, wordlists, payloads, databases)
READ_FLAGS = {
    "dig": ["-k"],
    "nmap": ["--excludefile", "--servicedb", "--versiondb", "--datadir", "--stylesheet"],
    "dnsrecon": ["-D", "--dictionary"],
    "dnsenum": ["-f", "--file"],
    "amass": ["-w", "-config"],
    "subfinder": ["-pc", "-config"],
    "masscan": ["--excludefile", "--readscan", "--hello-file", "--nmap-payloads", "--pcap-payloads"],
    "naabu": ["-config"],
    "dnsmap": ["-w"],
    "gobuster": ["-p", "-w", "--wordlist"],
    "p0f": ["-r", "-f"],
}

# tool -> flags that redirect traffic away from the target
REDIRECT_FLAGS = {
    "whois": ["-h"],
    "nmap": ["--dns-servers"],
    "dig": ["-q"],
    "host": ["-l"],
}

# nmap flags absent from `nmap --help` (arity_verification_vm1.md, finding 7)
NMAP_UNVERIFIED = [
    "--randomize-hosts", "-PR", "--allports", "--defeat-rst-ratelimit",
    "--defeat-icmp-ratelimit", "--disable-arp-ping", "--discovery-ignore-rst",
    "--resolve-all", "--unique", "--release-memory", "--adler32", "--stats-every",
    "--nsock-engine",
]

# tool -> flag -> values that become deny (zone transfer, decision 13)
DENY_VALUES = {"dig": {"-t": ["AXFR", "IXFR"]}, "host": {"-t": ["AXFR"]}}

PORT_LIMITS = {"max_ports": 1000, "warning_max_ports": 5000}


def deny(flags: dict, tool: str, name: str, reason: str) -> None:
    if name not in flags:
        raise SystemExit(f"{tool} {name}: flag not present in the policy")
    flags[name]["category"] = "deny"
    flags[name]["reason"] = reason


def main() -> None:
    policy = json.loads(SRC.read_text(encoding="utf-8"))
    tools = policy["tools"]
    active = set(policy["runtime"]["actions"])

    for table, reason in ((WRITE_FLAGS, WRITE_FILE), (READ_FLAGS, READ_FILE), (REDIRECT_FLAGS, REDIRECT)):
        for tool, names in table.items():
            if tool not in active:
                raise SystemExit(f"{tool}: not an active tool")
            for name in names:
                deny(tools[tool]["flags"], tool, name, reason)
    for name in NMAP_UNVERIFIED:
        deny(tools["nmap"]["flags"], "nmap", name, UNVERIFIED)

    for tool, flags in DENY_VALUES.items():
        for flag, values in flags.items():
            rule = tools[tool]["flags"][flag]
            for value in values:
                if value not in rule["values"]:
                    raise SystemExit(f"{tool} {flag} {value}: value not present")
                rule["values"][value] = "deny"

    # Rule 5: nmap -p limits.
    tools["nmap"]["flags"]["-p"]["port_list"] = dict(PORT_LIMITS)

    # Rule 2: unknown (free-text) values are denied.
    policy["defaults"]["unknown_value"] = "deny"

    # Rule 9: action table.
    actions = policy["runtime"]["actions"]
    actions["whois"]["domain_lookup"]["target_types"] = ["domain", "ip"]
    actions["nmap"]["service_detection"]["target_types"] = ["ip", "cidr"]
    actions["nmap"]["port_scan"] = {
        "target_types": ["ip", "cidr"],
        "base_risk": "LOW",
        "max_duration_seconds": 300,
        "required_options": ["-sT"],  # TCP connect; NEEDS ADMIN CONFIRMATION
    }

    # Administrator decision (2026-11-23): `nmap --exclude` stays allowed. Its value is
    # free text, so it needs the explicit per-flag opt-in (it only narrows the scan).
    tools["nmap"]["flags"]["--exclude"]["free_text"] = True

    # Rule 15: tested version (only the version actually seen on VM 1).
    tools["nmap"]["tested_version"] = "7.95"

    OUT.write_text(json.dumps(policy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("proposal written:", OUT.relative_to(HERE.parent.parent))


if __name__ == "__main__":
    main()
