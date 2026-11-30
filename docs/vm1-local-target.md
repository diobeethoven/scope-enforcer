# VM 1 handoff: the `local` target and the new actions (policy 2.1.0)

Policy 2.1.0 is active on VM 2. It adds actions that run on the lab host itself and therefore have no network target.
VM 1 (ShellSeek) must learn them before it can send such commands or verify their authorizations.
Nothing here changes the signature format, canonicalization or target normalization in `app/core/signing.py`.

## 1. The `local` sentinel

- The target string is exactly `local` (lowercase, no spaces, no trailing dot). It is a sentinel, never an allowed target.
- It is accepted only for actions whose target type is `local`. Every other action refuses it, and `local` actions refuse
  network targets (`10.99.99.1`, `192.0.2.1`).
- In the signature `local` is an ordinary target string (`5:local` in the canonical string). VM 1 must not normalize,
  lowercase, trim or special-case it.
- `LOCAL`, `Local`, `localhost` and `local.` are all rejected (`TARGET_FORMAT_INVALID`).

## 2. New actions

| Action | Tools | Target | Notes |
|---|---|---|---|
| `local_info` | pwd, whoami, hostname, date, uptime, uname, df, free, ip, ss, id, ifconfig, arp, netstat, route | `local` | read-only host information; unknown flag = DENY |
| `connectivity_check` | ping | allowed lab target (not `local`) | |
| `packet_capture` | tcpdump | `local` | always DENY (`TOOL_ALWAYS_DENIED`) |

Check `policy_v2/scope_rules.v2.1.0.candidate.json` (or `/admin/v1`) for the exact flags per tool. Do not copy limits into VM 1.

## 3. Test vectors

File: `policy_v2/local_target_vectors.json` (built by `policy_v2/build_local_vectors.py`). Copy it to VM 1 next to
`target_vectors.json`. It holds 22 cases (11 ALLOW, 11 DENY). Each case has the request, the expected decision, risk level,
`execution_allowed` and `reason_codes`. Each ALLOW case also has `v1` and `v2` canonical strings and signatures.

- The secret in the file is a DUMMY (`dummy_signing_secret`); never use it outside tests.
- The clock is fixed (`issued_at` 1700000000, 60 s), the policy hash is a dummy 64-char value, `profile_id` is `standard-2`.
- VM 1 verifier test: for each ALLOW case, rebuild the canonical string from the request fields and compare it, then
  compute the HMAC-SHA256 with the dummy secret and compare the signature (v1 and v2).
- VM 1 client test: the 11 DENY cases must never be sent as ALLOW by any local pre-check; if VM 1 pre-validates targets,
  it must let `local` through only for `local` actions and leave all other decisions to VM 2.

## 4. Verifying on VM 2 (dev tree)

    venv/bin/python -m pytest -q tests/test_local_vectors.py

Expected: all pass. Regenerate with `venv/bin/python policy_v2/build_local_vectors.py` only when the engine or policy changes;
then send the new file to VM 1 again.
