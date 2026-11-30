"""
Melengkapi policy_v2/scope_rules.v2.json dengan data yang dibutuhkan runtime
tetapi tidak ada di hasil riset: arity per flag, action, global_rules,
risk_policy, dan target scope.

Idempoten: dijalankan ulang menghasilkan file yang sama.
Jalankan:  venv/bin/python policy_v2/build_runtime.py

Sumber arity:
- 6 tool terverifikasi (whois, dig, nslookup, host, nmap, traceroute):
  arity_verification_vm1.md (--help/man di VM 1).
- 19 tool lain: DITEBAK dari pengetahuan umum tool tsb (arity_verified=false).
  Compiler membatasi tool ini maksimal WARNING (tidak pernah ALLOW otomatis).

Nilai arity:
  0         flag tanpa nilai
  1         flag dengan SATU nilai (token terpisah)
  "target"  flag yang nilainya adalah target yang ditambahkan di akhir argv
            (mis. dnsrecon -d); di parameters tampil tanpa nilai dan harus
            menjadi elemen TERAKHIR.
  "deny"    tidak dapat dinyatakan (nilai menempel, sintaks khusus, arity 2,
            bukan flag CLI): selalu DENY.
"""

import json
import re
from pathlib import Path

HERE = Path(__file__).parent
V2 = HERE / "scope_rules.v2.json"
MD = HERE / "arity_verification_vm1.md"

VERIFIED = ["whois", "dig", "nslookup", "host", "nmap", "traceroute"]

# Flag berarity 1 untuk tool yang belum terverifikasi. Flag lain = 0.
# "target" = flag pembawa target.
GUESSED_ARITY1 = {
    "dnsrecon": "-t -D -r -n --threads --lifetime -j -x -c --db --name_server "
                "--range --dictionary --xml --csv --json --type",
    "dnsenum": "--dnsserver -f -s --scrap -p --pages --threads -d --delay -t "
               "--timeout -o --output -e --exclude --file --subfile -u --update",
    "amass": "-w -asn -cidr -df -r -config -dns-qps -timeout -o -json",
    "subfinder": "-dL -s -es -r -rl -t -pc -config -o",
    "theHarvester": "-b -l -S -f -e",
    "masscan": "-p --ports --rate --max-rate --wait --retries -oX -oJ -oL -oB -oG "
               "--exclude --excludefile -iL --includefile --source-ip --adapter-ip "
               "--adapter-mac --router-mac --source-port --range -c --conf --resume "
               "--readscan --connection-timeout --http-user-agent --hello "
               "--hello-file --nmap-payloads --pcap-payloads --pcap --ttl --shard "
               "--seed --router-ip --adapter --vlan -e",
    "naabu": "-list -l -p -top-ports -exclude-hosts -rate -c -s -config -o -nmap-cli",
    "netcat": "-w -p -s -x -e -c -I -i -M -m -O -P -q -T -V -W -X",
    "mtr": "-c -i -s -a -F -P",
    "amap": "-i -o -c -C -T -t -p",
    "dmitry": "-t -o",
    "dnsmap": "-w -r -c -d -i",
    "gobuster": "--delay -o --output -p --pattern -t --threads -w --wordlist "
                "--wordlist-offset -u --url",
    "netdiscover": "-i -l -m -F -s -c -n",
    "p0f": "-i -r -f -o -s -u -S -t -m",
}
# Flag pembawa target (nilainya = target di akhir argv).
TARGET_FLAGS = {
    "dnsrecon": "-d --domain",
    "amass": "-d",
    "subfinder": "-d",
    "theHarvester": "-d",
    "naabu": "-host",
    "netdiscover": "-r",
}
# Tidak dapat dinyatakan sebagai arity 0/1 (arity 2, bukan flag CLI, dst.).
GUESSED_DENY = {
    "masscan": "--http-header --hello-string",
    "crtsh": "q output exclude",  # parameter URL, bukan flag CLI
}

# Flag yang membawa target/rentang tambahan atau membaca target dari file:
# nilainya tidak dapat dicocokkan dengan allowed_targets oleh Scope Enforcer,
# jadi selalu DENY walau riset (v2) menilainya allow/warning.
FORCE_DENY = {
    "dig": ["-f"],
    "amass": ["-df", "-cidr"],
    "subfinder": ["-dL"],
    "nmap": ["-iL", "--resume", "--script-args-file"],
    "masscan": ["-iL", "--includefile", "--range", "--resume", "-c", "--conf"],
    "naabu": ["-list", "-l"],
    "mtr": ["-F"],
    "amap": ["-i"],
    "netdiscover": ["-l"],
    "dnsrecon": ["-r", "--range"],
}

# Tool -> action -> aturan. Action dipakai backend (Laravel) sebagai "action".
ACTIONS = {
    "whois": {"domain_lookup": dict(target_types=["domain"], base_risk="LOW", max_duration_seconds=30)},
    "dig": {"dns_lookup": dict(target_types=["domain"], base_risk="LOW", max_duration_seconds=30)},
    "nslookup": {"dns_lookup": dict(target_types=["domain"], base_risk="LOW", max_duration_seconds=30)},
    "host": {"dns_lookup": dict(target_types=["domain"], base_risk="LOW", max_duration_seconds=30)},
    "nmap": {"service_detection": dict(target_types=["ip"], base_risk="LOW",
                                       max_duration_seconds=300, required_options=["-sV"])},
    "traceroute": {"trace_route": dict(target_types=["ip", "domain"], base_risk="LOW", max_duration_seconds=60)},
    "dnsrecon": {"dns_enumeration": dict(target_types=["domain"], base_risk="MEDIUM",
                                         max_duration_seconds=300, required_options=["-d"])},
    "dnsenum": {"dns_enumeration": dict(target_types=["domain"], base_risk="MEDIUM", max_duration_seconds=300)},
    "amass": {"subdomain_enumeration": dict(target_types=["domain"], base_risk="MEDIUM", max_duration_seconds=600)},
    "subfinder": {"subdomain_enumeration": dict(target_types=["domain"], base_risk="MEDIUM",
                                                max_duration_seconds=300, required_options=["-d"])},
    "assetfinder": {"subdomain_enumeration": dict(target_types=["domain"], base_risk="MEDIUM", max_duration_seconds=300)},
    "theHarvester": {"osint_harvest": dict(target_types=["domain"], base_risk="MEDIUM",
                                           max_duration_seconds=600, required_options=["-d"])},
    "shodan": {"passive_lookup": dict(target_types=["ip", "domain"], base_risk="MEDIUM", max_duration_seconds=60)},
    "censys": {"passive_lookup": dict(target_types=["ip", "domain"], base_risk="MEDIUM", max_duration_seconds=60)},
    "masscan": {"port_scan": dict(target_types=["ip", "cidr"], base_risk="MEDIUM", max_duration_seconds=300)},
    "naabu": {"port_scan": dict(target_types=["ip", "cidr"], base_risk="MEDIUM",
                                max_duration_seconds=300, required_options=["-host"])},
    "netcat": {"port_check": dict(target_types=["ip"], base_risk="MEDIUM", max_duration_seconds=60)},
    "mtr": {"trace_route": dict(target_types=["ip", "domain"], base_risk="MEDIUM", max_duration_seconds=120)},
    "amap": {"service_detection": dict(target_types=["ip"], base_risk="MEDIUM", max_duration_seconds=300)},
    "dmitry": {"info_gathering": dict(target_types=["ip", "domain"], base_risk="MEDIUM", max_duration_seconds=300)},
    "dnsmap": {"subdomain_bruteforce": dict(target_types=["domain"], base_risk="MEDIUM", max_duration_seconds=600)},
    "gobuster": {"web_enumeration": dict(target_types=["domain", "ip"], base_risk="MEDIUM", max_duration_seconds=600)},
    "netdiscover": {"host_discovery": dict(target_types=["cidr"], base_risk="MEDIUM",
                                                  max_duration_seconds=300, required_options=["-r"])},
    "p0f": {"passive_fingerprint": dict(target_types=["ip"], base_risk="MEDIUM", max_duration_seconds=300)},
    # crtsh: tidak ada action (parameternya bukan flag CLI) -> tool ditolak.
}

# Batas nilai flag bertipe daftar port.
PORT_LIST_LIMITS = {
    "nmap": {"-p": dict(max_ports=10, warning_max_ports=100)},
    "masscan": {"-p": dict(max_ports=10, warning_max_ports=100),
                "--ports": dict(max_ports=10, warning_max_ports=100)},
    "naabu": {"-p": dict(max_ports=10, warning_max_ports=100)},
}


def parse_md() -> dict[str, dict[str, set[str]]]:
    out: dict[str, dict[str, set[str]]] = {}
    tool = None
    for line in MD.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^## (\S+) — \d+ flags", line)
        if m:
            tool = m.group(1)
            out[tool] = {"0": set(), "1": set(), "deny": set()}
            continue
        if tool is None or not line.startswith("- **"):
            continue
        m = re.match(r"^- \*\*(arity 0|arity 1|attached|special)[^*]*\*\*\s*(.*)$", line)
        if not m:
            continue
        kind = {"arity 0": "0", "arity 1": "1"}.get(m.group(1), "deny")
        # Hanya bagian daftar flag: berhenti di tanda ' — ' / '(' agar catatan tidak ikut.
        text = m.group(2)
        for tok in text.split():
            if tok == "-" or tok.startswith("<") or not re.fullmatch(r"[-+@A-Za-z0-9_.<>=]+", tok):
                continue
            out[tool][kind].add(tok)
    return out


def main() -> None:
    policy = json.loads(V2.read_text(encoding="utf-8"))
    md = parse_md()

    for name, tool in policy["tools"].items():
        flags = tool.get("flags", {})
        tool["arity_verified"] = name in VERIFIED
        for flag, rule in flags.items():
            if name in VERIFIED:
                groups = md[name]
                if flag in groups["0"]:
                    arity = 0
                elif flag in groups["1"]:
                    arity = 1
                elif flag in groups["deny"]:
                    arity = "deny"
                elif not flag.startswith(("-", "+")):
                    arity = "deny"  # pseudo-flag (<interactive>, @, axfr, ls): sintaks khusus
                else:
                    raise SystemExit(f"{name} {flag}: tidak ada di arity_verification_vm1.md")
                if flag == "-x" and name == "dig":
                    arity = "deny"  # reverse lookup: lihat keputusan di bawah
            else:
                if flag in GUESSED_DENY.get(name, "").split():
                    arity = "deny"
                elif flag in TARGET_FLAGS.get(name, "").split():
                    arity = "target"
                elif flag in GUESSED_ARITY1.get(name, "").split():
                    arity = 1
                else:
                    arity = 0
            rule["arity"] = arity
            limits = PORT_LIST_LIMITS.get(name, {}).get(flag)
            if limits:
                rule["port_list"] = limits

    # Flag yang dipakai tabel tapi tidak ada di v2 -> salah ketik.
    for name, flags in FORCE_DENY.items():
        for flag in flags:
            if flag not in policy["tools"][name].get("flags", {}):
                raise SystemExit(f"force_deny {name} {flag}: tidak ada pada flags v2")
    for table in (GUESSED_ARITY1, TARGET_FLAGS):
        for name, text in table.items():
            for flag in text.split():
                if flag not in policy["tools"][name].get("flags", {}):
                    raise SystemExit(f"{name} {flag}: tidak ada pada flags v2")

    policy["defaults"]["unknown_flag"] = "deny"
    policy["defaults"]["unknown_subcommand"] = "deny"
    policy["engagement"]["scope_name"] = "Web Pentest Laboratory"
    policy["engagement"]["allowed_targets"] = [
        # PLACEHOLDER (RFC 5737, dokumentasi). Ganti dengan target engagement.
        {"type": "ip", "value": "192.0.2.1"},
    ]
    policy["runtime"] = {
        "default_policy": "DENY",
        "global_rules": {
            "max_parameters": 20,
            "forbidden_characters": [";", "|", "&", "$", "`", "<", ">", "(", ")", "{", "}",
                                     "\\", "\"", "'", "!", "*", " "],
        },
        "risk_policy": {"LOW": "ALLOW", "MEDIUM": "WARNING", "HIGH": "DENY"},
        "unverified_arity_max_decision": "warning",
        "force_deny": FORCE_DENY,
        "actions": ACTIONS,
    }
    V2.write_text(json.dumps(policy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("ok:", sum(len(t.get("flags", {})) for t in policy["tools"].values()), "flags")


if __name__ == "__main__":
    main()
