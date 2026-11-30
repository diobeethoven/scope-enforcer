# Deploying policy v2 to the running Scope Enforcer (VM 2)

**Status: runbook only. Nothing in this document has been executed.**
It is carried out by the administrator (Dio) together with Claude in chat, not by an
automated session. Every step says what it does, the expected result and how to verify it.

Machine for every command: **VM 2** (Ubuntu 24.04, `192.168.140.20`) unless a step says VM 1.
Dev tree: `~/scope-enforcer` (user `enforcer`). Running service: `/opt/scope-enforcer`
(owner `root:scope-enforcer`, mode 750), unit `scope-enforcer.service`.

> Never `cat`, print, log or paste `.env`, `API_SECRET` or `SIGNING_SECRET`. Steps below only
> ever read the non-secret `SCOPE_RULES_PATH` line.

## 0. What changes

| Part | Change |
|---|---|
| Policy data | New file in the v2 research format, `policy_version` `2.0.0` (active now: `1.0.1`) |
| Engine code | The service must run the v2-aware loader and validators (`app/core/policy.py`, `app/core/policy_v2.py`, `app/services/parameter_validator.py`) |
| Tooling | New offline checker `app/core/policy_check.py` |
| API contract, signing, `routes.py` | **Unchanged** |

There is no `POLICY_SCHEMA` switch: the loader recognises a v2 file by its top-level `meta`
key and compiles it into the internal `ScopePolicy`; an invalid file raises `PolicyError` and the
service does not start (fail-closed).

Behaviour that changes for users of the API (tell the ShellSeek side):

- `nmap -p`: ALLOW up to 1000 ports, WARNING 1001–5000, DENY above (`-p-` DENY). Was: ALLOW up to 65535 (1.0.1).
- Free-text flag values (e.g. `nmap --host-timeout`, `whois -s`) are DENY; `nmap --exclude` stays ALLOW.
- Flags that read or write files, redirect traffic (`dig -q`, `whois -h`, `nmap --dns-servers`) or perform a zone transfer are DENY.
- New: `nmap port_scan` (requires `-sT`), `whois` accepts an IP, `nmap` accepts a CIDR target.
- 19 additional tools are compiled with unverified arity and can never be ALLOW (WARNING at best).
- The real lab target must replace the placeholder `192.0.2.1` in `engagement.allowed_targets` (see step 2).
- Scenario expectations of the ShellSeek integration test (`--group=vm2`) were written for 1.0.1 and may need updating.

## 1. Pre-flight in the dev tree (no sudo, no service impact)

```bash
cd ~/scope-enforcer
venv/bin/python -m pytest -q                      # whole suite must be green
venv/bin/python -m app.core.policy_check policy_v2/proposed/scope_rules.v2.proposed.json
```

Expected: `... passed` with no failures, then `OK policy_version=2.0.0 tools=24 allowed_targets=1`, exit code 0
(`echo $?` prints `0`). Review the diff once more: `less policy_v2/proposed/scope_rules.v2.proposed.diff`.

## 2. Prepare the final policy file (dev tree, no sudo)

Copy the proposal and set the real engagement targets. **Do not guess targets**; use only approved lab hosts.

```bash
cd ~/scope-enforcer
cp policy_v2/proposed/scope_rules.v2.proposed.json ~/scope-enforcer/policy_v2/final/scope_rules.v2.final.json
$EDITOR ~/scope-enforcer/policy_v2/final/scope_rules.v2.final.json            # edit engagement.allowed_targets only
venv/bin/python -m app.core.policy_check ~/scope-enforcer/policy_v2/final/scope_rules.v2.final.json
sha256sum ~/scope-enforcer/policy_v2/final/scope_rules.v2.final.json          # note the hash
```

Expected: `OK policy_version=2.0.0 ...`. An empty `allowed_targets` list is valid (everything is DENY) and
is a safe state if the targets are not decided yet. CIDR wider than `/16` and IPv6 are rejected by the checker.

## 3. Back up the current deployment (administrator, `sudo`)

```bash
TS=$(date +%Y%m%d-%H%M%S)
sudo mkdir -p /opt/scope-enforcer-backup-$TS
sudo cp -a /opt/scope-enforcer/app /opt/scope-enforcer-backup-$TS/app
sudo cp -a /opt/scope-enforcer/.env /opt/scope-enforcer-backup-$TS/.env     # copy only, never display
sudo grep -E '^SCOPE_RULES_PATH=' /opt/scope-enforcer/.env || echo "SCOPE_RULES_PATH not set (default is used)"
```

Expected: the backup directory contains `app/` (including the active policy `app/storage/scope_rules.json`,
version 1.0.1) and `.env`; the `grep` prints a path only. **Write the printed path down**: step 5 needs it.
Verify: `sudo ls /opt/scope-enforcer-backup-$TS/app/storage` lists `scope_rules.json`.
Also keep the history log: it lives in `app/storage/` and is append-only; do not delete or rotate it now.

## 4. Compare code (administrator, `sudo`)

I could not read `/opt` from the dev session, so the code in `/opt` may or may not already contain the v2 loader.

```bash
sudo diff -rq ~/scope-enforcer/app /opt/scope-enforcer/app -x __pycache__ -x storage
```

Expected differences are limited to the files listed in section 0 (and nothing under `app/core/signing.py`
or `app/api/routes.py`, which must be identical). Any other difference: **stop and ask in chat** before continuing.

## 5. Install code and policy (administrator, `sudo`)

Preserve the owner, group and mode of each destination file instead of assuming them:

```bash
put() {  # put <src> <dst>: copy keeping the destination's owner/group/mode
  local o g m
  o=$(sudo stat -c %U "$2" 2>/dev/null || echo root); g=$(sudo stat -c %G "$2" 2>/dev/null || echo scope-enforcer)
  m=$(sudo stat -c %a "$2" 2>/dev/null || echo 640)
  sudo install -o "$o" -g "$g" -m "$m" "$1" "$2"
}
cd ~/scope-enforcer
for f in app/core/policy.py app/core/policy_v2.py app/core/policy_check.py app/services/parameter_validator.py; do
  put "$f" "/opt/scope-enforcer/$f"
done
# Policy: use the path printed in step 3 (default shown here). Keep the old file next to it first.
sudo cp -a /opt/scope-enforcer/app/storage/scope_rules.json /opt/scope-enforcer/app/storage/scope_rules.json.bak-1.0.1
put ~/scope-enforcer/policy_v2/final/scope_rules.v2.final.json /opt/scope-enforcer/app/storage/scope_rules.json
sudo sha256sum /opt/scope-enforcer/app/storage/scope_rules.json   # must equal the hash from step 2
```

If `SCOPE_RULES_PATH` in `/opt/.env` points somewhere else, install the policy at that path instead.
Do **not** edit `.env` unless the path must change; if it does, edit it with `sudoedit` and never print it.

Offline check of the installed file with the installed code (as the service user, no network):

```bash
sudo -u scope-enforcer /opt/scope-enforcer/venv/bin/python -m app.core.policy_check /opt/scope-enforcer/app/storage/scope_rules.json
```

Run it from `/opt/scope-enforcer` (`cd` there inside the same `sudo -u` shell if the module is not found).
Expected: `OK policy_version=2.0.0 ...`. If it prints errors, **do not restart**: go to the rollback section.

## 6. Restart and verify (administrator, `sudo`)

```bash
sudo systemctl restart scope-enforcer
systemctl is-active scope-enforcer                       # expected: active
sudo journalctl -u scope-enforcer -n 30 --no-pager       # expected: started, no traceback / PolicyError
curl -s -o /dev/null -w '%{http_code}\n' http://192.168.140.20:8000/health   # expected: 200 (from VM 1; port 8000 only accepts VM 1)
```

`GET /health` does not show the policy version. Confirm `2.0.0` from **VM 1** with the read-only integration
suite (reads the token from its configured file, executes nothing):

```bash
# VM 1, in ~/shellseek-app
./vendor/bin/pest --group=vm2
```

Expected: scenarios run against the live service; in the report the responses carry `policy_version` `2.0.0`.
Some 1.0.1-era expectations may fail (for example large `-p` lists, which are now WARNING/DENY): that is a
test expectation to update on the ShellSeek side, not a service fault. Alternatively check the newest line of
the history log (as root) for `"policy_version":"2.0.0"`.

Done when: unit active, `/health` 200, a known-good command is ALLOW with a valid signature, and a forbidden one
(`-oN`, `--script`, an out-of-scope target) is DENY, all reporting `2.0.0`.

## 7. Rollback (use at once if any check above fails)

A policy that fails to load keeps the service from starting; ShellSeek then sees timeouts and treats them as DENY
(fail-closed), so rolling back quickly is safe.

```bash
sudo cp -a /opt/scope-enforcer-backup-$TS/app/. /opt/scope-enforcer/app/      # restores code and policy 1.0.1
# only if you changed .env in step 5:
sudo cp -a /opt/scope-enforcer-backup-$TS/.env /opt/scope-enforcer/.env
sudo systemctl restart scope-enforcer
systemctl is-active scope-enforcer
curl -s -o /dev/null -w '%{http_code}\n' http://192.168.140.20:8000/health    # from VM 1; expected 200
```

Expected: `active`, `200`, and new history lines report `"policy_version":"1.0.1"`. Note the restore also
copies the backed-up `app/storage` (including the history log as it was at backup time): if you want to keep
log entries written since step 6, restore only `app/core`, `app/services` and `app/storage/scope_rules.json`
instead of the whole `app/` directory.

## 8. After a successful rollout

- Update the project notes: active policy `2.0.0`, the engagement target set, date.
- Tell the ShellSeek session: new policy version, changed `-p` limits, new `port_scan` action, DENY list.
- Keep `/opt/scope-enforcer-backup-$TS` until the next successful rollout, then remove it deliberately.
- Policy changes after this follow the same path: edit in the dev tree, `policy_check`, pytest, backup, install, restart, verify.

## Known open points (not blockers for this runbook)

- `nmap port_scan` currently requires `-sT`; confirm this is the intended meaning of "TCP connect".
- Timing flags (`--host-timeout`, `--max-retries`, ...) are DENY until numeric bounds are defined per flag.
- 13 nmap flags absent from `nmap --help` on VM 1 (7.95) are DENY until verified on Parrot.
- `routes.py` writes the history entry (ALLOW) before the authorization is signed; if signing fails the client
  gets DENY but the log still says ALLOW. Not changed here.
