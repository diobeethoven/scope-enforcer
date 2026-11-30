# Arity verification (VM 1, Parrot) — tools: whois, dig, nslookup, host, nmap, traceroute

Method: `<tool> --help` / `man <tool>` on VM 1 (read-only, no network traffic, no scan). Source policy: `~/Downloads/scope_rules.json` v1.0.0.
Arity = number of SEPARATE value tokens after the flag (`-p 80` = 1). `attached` = value glued to the token (`+tries=3`, `-type=MX`) and cannot be expressed as arity 0/1.
Target is appended last by ShellSeek (argv = binary + parameters + target), so positional host/hostname/domain is never a flag value.

## whois — 29 flags
- **arity 0 (confident):** --help --no-recursion --verbose --version -B -G -H -I -K -L -M -R -a -b -c -d -l -m -r -x
- **arity 1, separate token (confident, from help/man):** -T -g -h -i -p -s -t -v
- **attached value (needs backend decision, suggest DENY):** -
- **special syntax (suggest DENY or keep out of v2):** -q

## dig — 52 flags
- **arity 0 (confident):** +all +answer +cdflag +cookie +dnssec +identify +ignore +multiline +noall +norecurse +nsid +nssearch +proxy +proxy-plain +recurse +short +stats +tcp +tls +trace +vc +yaml -4 -6 -h -m -r -u -v -x
- **arity 1, separate token (confident, from help/man):** -b -c -f -k -p -q -t -y
- **attached value (needs backend decision, suggest DENY):** +bufsize +edns +ednsflags +ednsopt +https +opcode +padding +qid +retry +subnet +timeout +tries
- **special syntax (suggest DENY or keep out of v2):** @ axfr

## nslookup — 22 flags
- **arity 0 (confident):** -d2 -debug -fail -nofail -norecurse -nosearch -novc -recurse -search -vc -version
- **arity 1, separate token (confident, from help/man):** -
- **attached value (needs backend decision, suggest DENY):** -class -domain -ndots -port -query -querytype -retry -timeout -type
- **special syntax (suggest DENY or keep out of v2):** <interactive> ls

## host — 21 flags
- **arity 0 (confident):** -4 -6 -A -C -T -U -V -a -d -l -r -s -v -w
- **arity 1, separate token (confident, from help/man):** -N -R -W -c -m -p -t
- **attached value (needs backend decision, suggest DENY):** -
- **special syntax (suggest DENY or keep out of v2):** -

## nmap — 139 flags
- **arity 0 (confident):** --adler32 --allports --append-output --badsum --defeat-icmp-ratelimit --defeat-rst-ratelimit --disable-arp-ping --discovery-ignore-rst --iflist --no-stylesheet --noninteractive --open --osscan-guess --osscan-limit --packet-trace --privileged --randomize-hosts --reason --release-memory --resolve-all --script-trace --script-updatedb --send-eth --send-ip --system-dns --traceroute --unique --unprivileged --version-all --version-light --version-trace --webxml -6 -A -F -O -PE -PM -PP -PR -Pn -R -V -d -f -h -n -r -sA -sC -sF -sL -sM -sN -sO -sS -sT -sU -sV -sW -sX -sY -sZ -sn -v
- **arity 1, separate token (confident, from help/man):** --data --data-length --data-string --datadir --dns-servers --exclude --exclude-ports --excludefile --host-timeout --initial-rtt-timeout --ip-options --max-hostgroup --max-os-tries --max-parallelism --max-rate --max-retries --max-rtt-timeout --max-scan-delay --min-hostgroup --min-parallelism --min-rate --min-rtt-timeout --mtu --nsock-engine --port-ratio --proxies --resume --scan-delay --scanflags --script --script-args --script-args-file --script-help --script-timeout --servicedb --source-port --spoof-mac --stats-every --stylesheet --top-ports --ttl --version-intensity --versiondb -D -S -T -b -e -g -iL -iR -oA -oG -oN -oS -oX -p -sI
- **attached value (needs backend decision, suggest DENY):** --script=auth --script=brute --script=default --script=discovery --script=dos --script=exploit --script=fuzzer --script=intrusive --script=safe --script=vuln -PA -PO -PS -PU -PY -p-
- **special syntax (suggest DENY or keep out of v2):** -

## traceroute — 34 flags
- **arity 0 (confident):** --back --help --mtu -4 -6 -A -D -F -I -T -U -UL -V -d -e -n -r
- **arity 1, separate token (confident, from help/man):** -M -N -O -P -f -g -i -l -m -p -q -s -t -w -z
- **attached value (needs backend decision, suggest DENY):** --fwmark --sport
- **special syntax (suggest DENY or keep out of v2):** -

## Findings to verify / decide
1. **Attached-value flags**: dig 12, nslookup 9, traceroute 2, nmap 16 (-PS/-PA/-PU/-PY/-PO, -p-, --script=<x> forms) cannot have arity 0 or 1. Suggest DENY in v2. Consequence: every nslookup option is `-opt=value` (man: `nslookup -query=hinfo -timeout=10`), so only plain `nslookup <domain>` works.
2. **nmap -T**: man documents `-T paranoid|sneaky|polite|normal|aggressive|insane` with a space, and `-T4` glued also exists. Treat `-T 4` as arity 1; glued `-T4` is DENY (unknown flag). Safe check for Dio if wanted: `nmap -T 4 --iflist` (prints local interfaces only, no probes) — NOT run by Claude.
3. **whois -q** takes an OPTIONAL value (`-q [version|sources|types]`): ambiguous, suggest DENY.
4. **dig -x**: value is an IP, but ShellSeek appends the target last, so `parameters:["-x"] + target` = `dig -x <ip>`. Arity 0 is right, but action `dns_lookup` accepts domain targets only, so reverse lookup is DENY by type. Decide if `dns_lookup` should also accept ip for -x.
5. **dig pseudo-flags**: `axfr` is a query type (positional), `@` is `@server` glued. Not real flags; suggest DENY.
6. **nslookup/dig `not_in_help`**: nslookup -h only prints `Invalid option: h` (verified against man instead). dig `+norecurse`/`+noall` are `+[no]recurse`/`+[no]all` forms: valid, just spelled differently in help.
7. **nmap flags missing from `--help` (present in man or Nmap 7.95?)**: --randomize-hosts -PR --allports --defeat-rst-ratelimit --defeat-icmp-ratelimit --disable-arp-ping --discovery-ignore-rst --resolve-all --unique --release-memory --adler32 --stats-every --nsock-engine --servicedb --versiondb. Policy claims `nmap --help & man nmap (Nmap 7.98)`; VM 1 has **Nmap 7.95**, so some may not exist here. Suggest DENY until `man nmap` on the lab host confirms.
8. **-v / -d (nmap, dig)** may be repeated (`-vv`, `-dd`): glued form is unknown flag => DENY unless repeated as separate `-v -v`.
9. **Version mismatch**: policy cites nmap 7.98, VM 1 has 7.95; BIND tools 9.20 per policy (check `dig -v`).

## Keputusan migrasi v2 (22 Nov 2026)
1. Flag attached-value / sintaks khusus (poin 1, 3, 5): **DENY** (`arity: "deny"` di v2).
2. nmap `-T 4` terpisah = arity 1 (enum); `-T4` menempel = flag tidak dikenal -> DENY (poin 2, 8).
3. `dig -x`: **DENY** (poin 4; `dns_lookup` hanya menerima target domain).
4. Flag tidak dikenal: **DENY** (`defaults.unknown_flag = "deny"`, bukan `warning`).
5. 19 tool lain: arity **ditebak** (`arity_verified: false`) -> keputusan dibatasi maks. WARNING. Verifikasi dengan `--help` di VM 1 lalu ubah `build_runtime.py`.
6. Flag pembawa target (`dnsrecon -d`, `subfinder -d`, `amass -d`, `theHarvester -d`, `naabu -host`, `netdiscover -r`) arity `"target"`: tanpa nilai, wajib parameter terakhir.
7. `force_deny` (di `build_runtime.py`): flag yang membaca target dari file atau membawa rentang tambahan (`nmap -iL`, `masscan --range`, dst.) selalu DENY karena tidak bisa dicocokkan dengan `allowed_targets`.
8. `engagement.allowed_targets` berisi placeholder `192.0.2.1`; ganti dengan target engagement.
