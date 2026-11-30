# Scope Enforcer (VM 2) — project context

Thesis project: **"Implementation of a Scope Enforcer in LLM-Based Web Penetration Testing Using a Local LLM"**.
This file is the standing context for every work session on **VM 2**. It contains **no secrets**, only paths and names.

Communication: explain to the user (Dio) in **Indonesian**. Code, comments, file names and commits in **English**
(existing messages returned by the API are Indonesian by design; keep that style for API messages).

## 1. What this is

The independent validator service. A separate app on VM 1 (ShellSeek, Laravel) sends it a structured command
(`tool`, `action`, `target`, `parameters`) produced by an untrusted local LLM. This service decides
**ALLOW / WARNING / DENY** and, for ALLOW only, returns an HMAC-signed authorization valid for 60 s.
It never runs pentest tools and never runs the LLM. It is the **sole source** of scope decisions.

Machine: Ubuntu 24.04 host `enforcement`, user `enforcer`, `192.168.140.20:8000`. The VM 1 side
(`~/shellseek-app`, host-only `192.168.140.1`) is **not** in this repo; its code is never edited from here.

## 2. Layout

| Path | Purpose |
|---|---|
| `~/scope-enforcer` | **Dev tree** (this repo, no git). All work happens here. |
| `/opt/scope-enforcer` | **Running service** (`root:scope-enforcer`, 750), unit `scope-enforcer.service`, user `scope-enforcer`. |
| `app/api/routes.py` | `POST /api/v1/validate`, `GET /health` |
| `app/schemas/` | request (`command_schema.py`) and response (`response_schema.py`) models, Pydantic v2, `extra="forbid"` |
| `app/services/` | `command_parser` → `target_validator` → `tool_validator` → `parameter_validator` → `risk_assessment` → `decision_engine` → `history_logger`; `reason_builder` builds structured reasons |
| `app/core/` | `config`, `policy` (+ `policy_v2` compiler, `policy_check`), `signing`, `security`, `reason_codes` |
| `app/core/policy_store.py`, `policy_runtime.py`, `ceiling.py`, `policy_file.py`, `guidance.py`, `app/api/admin.py` | Phase 3: versioned policy store (immutable versions, ONE active pointer, archive/trash, append-only audit), hot reload, ceiling check, strict upload schema, admin API `/admin/v1` |
| `policy_v2/` | policy sources (`scope_rules.v2.json` active data, candidates, backups, `final/`, `proposed/`); `profiles/standard-{1,2}.json`, `ceiling.json`, `policy.schema.json` (candidates built by `build_profiles.py`, NOT installed) |
| `docs/` | `vm1-local-target.md` (VM 1 handoff for `local`), `deploy-policy-v2.md` (+ `.sh`) runbook, `deploy-policy-store.md` (manual install of the store, Phase 3), `response-contract.md` (response contract incl. all reason codes), `policy-format-spec.md`, `admin-api.md`. There is no README in this repo. |
| `tests/` | Pytest suite (fixtures in `tests/fixtures`; tests never use the production policy or real secrets) |

Stack: Python 3.12, FastAPI, Pydantic v2, uvicorn, pytest, venv in `venv/` (`venv/bin/python -m pytest -q`).

## 3. Pipeline and decision rules

`evaluate()` in `decision_engine.py`: parser → target → tool → parameters → risk → `decide()`.

- **Default-deny and fail-closed everywhere.** Any exception, missing or wrong-typed result, unloadable policy,
  signing failure or history-write failure ends as DENY (risk HIGH). `decide()` and `evaluate()` never raise.
- Risk is the max of all factors. LOW → ALLOW, MEDIUM → WARNING, HIGH → DENY (via the policy `risk_policy`, strictest wins).
- `execution_allowed` is true **only** for ALLOW (enforced in `ValidationResponse`). `authorization` exists only for ALLOW.
- Malformed requests still get HTTP 200 + DENY and are logged. Other statuses: 401 bad token, 413 too large, 500 internal.
- Reasons never echo user input; reasons are static text (some parameter reasons contain a count, kept as is).

## 4. API contract (do not break; additive changes only)

`POST /api/v1/validate`, `Authorization: Bearer <API_SECRET>`, body ≤ 16 KB, fields
`request_id`, `tool`, `action`, `target`, `parameters`, `requested_by`, all required, unknown fields rejected.
Response fields: `request_id`, `decision`, `risk_level`, `execution_allowed`, `reasons`, `validation`,
`policy_version`, `authorization` (ALLOW only), plus **`reason_details`** and **`checks`** (added 2026-11-28,
display only, never part of the signature). Full contract and closed code list: `docs/response-contract.md`.

- The signature format in `app/core/signing.py` is a contract with VM 1 (which verifies it against copies of this file
  and test vectors). **Do not change signing, canonicalization or target normalization** without telling Dio, because the
  VM 1 verifier and `target_vectors.json` would have to change too.
- `reason_details` / `checks` are built only from results the validators already computed (`reason_builder.py`). They must
  never contain logic that influences a decision. Codes live in one closed list: `app/core/reason_codes.py`. Messages are
  Indonesian, one sentence, ≤ 160 chars, with **no policy contents** (no allowed targets, no numeric limits, no file names).
- History: one JSONL line per decision (`history_logger.py`, whitelist of fields, append-only, `O_NOFOLLOW`, flock+fsync).
  Records include `reason_codes` (codes only). Raw input of malformed requests is never logged.

## 5. Policy

Policy content is owned by Dio (admin-only) and is **not** to be edited casually. Active policy in `/opt`: **2.1.0** since 2026-11-29 (flag-based
v2 file with top-level `meta`; the loader autodetects it and compiles it into `ScopePolicy`; previous 2.0.2 kept as
`scope_rules.json.bak-2.0.2` on VM 2). 23 tools: the original six (unchanged since 2.0.2) plus basic Linux commands (see Progress, Phase 2). The six: whois
(`domain_lookup`), dig/nslookup/host (`dns_lookup`), nmap (`service_detection`, `port_scan`), traceroute (`trace_route`);
default-deny; unknown flag or value is DENY; `nmap -p` ALLOW ≤ 1000 ports, WARNING ≤ 5000, DENY above and `-p-`.
Allowed targets: lab alias `10.99.99.1` and documentation address `192.0.2.1`. Never guess targets.

- Policy changes follow `docs/deploy-policy-v2.md` only (dev file → `app.core.policy_check` → `sudo install` → hash → restart),
  done by Dio together with Claude in chat. Never apply the old v1 procedure.
- WARNING is never executed by `/validate` itself (`execution_allowed` false). With `APPROVAL_ENABLED=true` a human can approve an approvable WARNING through `POST /api/v1/approve` (section 5c); only then does VM 1 get an approval authorization.

## 5b. Policy store (Phase 3, INSTALLED and ENABLED on `/opt` since 2026-11-29)

`POLICY_STORE_ENABLED=false` (default) = the single-file behaviour above. When enabled: exactly one active pointer
(`active.json`), chosen only by an administrator through `/admin/v1` (separate `ADMIN_API_SECRET`; the validation token
cannot call it and vice versa); never by Laravel per request and never by the LLM. Versions are immutable (409 on re-upload);
archive never touches the active one; soft delete only for never-active versions; rollback = activating an earlier version
(audited as `rollback`). `ceiling.json` is owned by root and NOT writable through the API: no profile may be looser than it
(checked on upload, activation and every load); rm, mv, cp, chmod, kill, sudo, bash, sh, curl, wget, tcpdump can never be
opened. A missing/broken pointer, hash mismatch, bad JSON or ceiling violation = DENY everything with `policy_unavailable`;
the service stays up and `/health` stays `ok` in store mode. Profiles differ ONLY in intensity (Standard 1 never looser than
Standard 2). `source`/`sources`/`description`/guidance are display-only and must never influence a decision. Never invent a
source: anything not provable from local files is `design_decision` or `verified: false`. Authorization v2
(`auth_version: 2`) binds `profile_id` and `policy_sha256`; it is issued only when `AUTH_VERSION_ISSUE=2` (VM 1 must accept
both first); v2 never falls back to v1 silently. The dev `config.py` has the new settings but is NEVER copied to `/opt`.

## 5c. Human approval of WARNING (Phase 4, code INSTALLED on `/opt` 2026-11-29, feature ENABLED 2026-11-30)

Reverses the 2026-11-23 decision (agreed by Dio and the supervisor). `APPROVAL_ENABLED=false` (default; now `true` on `/opt`) = route absent (404), no
WARNING recorded, `approvable` absent, `/validate` byte-identical to before. When enabled: every WARNING is recorded open
(`app/core/approval_store.py`, one file per `request_id` under `APPROVAL_DATA_DIR`, atomic, command text not stored) and
`approvable` is added to the response. `POST /api/v1/approve` (own token `APPROVAL_API_SECRET`) re-evaluates the SAME command
against the policy active NOW via `routes._evaluate`; DENY is never approvable; unknown/expired/used/changed command/changed
reasons/not approvable are refused with distinct codes; success = `auth_version: 3`, `kind: "approval"` (signs kind,
approval_of, approved_by, command, profile, policy hash), single use. Audit in `<dir>/audit.jsonl`. Details: `docs/approval-api.md`,
install order and rollback: `docs/deploy-approval.md`. v1/v2 ALLOW tokens are unchanged; v3 never verifies as ALLOW.
`NOT_APPROVABLE_CODES` in `reason_codes.py` is empty on purpose: DECIDED 2026-11-30 (Dio) to keep it empty, so every WARNING that is not DENY can be approved by a human. Reason: the approval step is the point of the design, every approval is audited, single use and bound to command + policy hash; the mechanism is per reason code, not per command (e.g. `dig axfr` and `dig -p` share `PARAM_OPTION_NEEDS_REVIEW`), so blocking a code would close a whole group. Revisit only with finer-grained WARNING codes (additive change to `reason_codes.py` + differential tests). No duration risk factor exists yet.

## 6. Hard rules for a session

- Work in the dev tree. **Do not touch `/opt/scope-enforcer`, systemd units, the running service or `.env`**, and do not use
  `sudo` or restart anything, unless Dio explicitly asks in that session (deployments are done on request, with a backup and a
  diff of dev vs `/opt` first; `config.py` and `app/storage/` legitimately differ between dev and `/opt`: leave them).
- Never cat, print, log or paste `.env`, `API_SECRET` or `SIGNING_SECRET`; never create fake production secrets.
  Tests use dummy values only. Never run pentest tools (nmap, whois, ...) here; no network access in tests.
- Do not weaken or delete existing tests. A test that compares a whole response may be extended only to add new fields, and
  must be reported. Every change that touches decisions needs a differential test proving old fields are unchanged.
- Never claim success before the suite actually ran; show the real output including failures.
- Commit only when asked (this tree is not a git repository). Keep dependencies minimal (disk is tight).

## 7. Working agreement

Work in stages: short plan or read-only inspection in Indonesian → wait for "lanjut" → implement → run tests → report real results
and the exact list of changed files (paths relative to `~/scope-enforcer`) → wait for approval. Every command given to the user
states which machine it runs on, the command, the expected result and how to verify it. Deploying to `/opt` copies **only** the
reported files (they often depend on each other: copy them together), then restarts the service and checks `GET /health`.

## 8. Progress

- [x] Engine, API, signing, history, policy v2 loader (2026-11-13 .. 11-23). Policy 2.0.2 active.
- [x] Phase 1 — structured reasons (2026-11-28): `reason_details` + `checks` on every 200 response (also for ALLOW), `reason_codes` in
  the history record. 703 tests green (668 before). Differential tests plus a 69,000-case comparison of `parameter_validator`
  against the pre-change version showed no change in decisions. Deployed to `/opt` and confirmed from VM 1 by Dio. Backup folder
  removed afterwards at Dio's request, so a rollback has to be rebuilt from the dev tree.

- [x] Phase 2 — policy engine extension + candidate 2.1.0 (2026-11-29), DEPLOYED to `/opt` on 2026-11-29 (code, then policy 2.1.0; service active, `/health` 200; not yet re-tested from VM 1). Engine: local-target sentinel `local` (only for
  actions with target type `local`, never an allowed target), per-action positional rules (`max_positional`, `positional`), `required_any_of`,
  companion rules, `number_min` (decimal lower bound), `pattern` values, opt-in bundled flags (`ss -tuln`), generic object/verb tables,
  `always_deny`. Candidate `policy_v2/scope_rules.v2.1.0.candidate.json` (built by `policy_v2/build_candidate_2_1_0.py`, sha256
  `b6e419e7…f155`): 23 tools (six active tools unchanged; plus ping, ip, ss, hostname, ifconfig, arp, netstat, route, tcpdump
  always-deny, pwd, whoami, id, date, uptime, uname, df, free). tracepath stays pending (not installed on the lab host). Every new flag is
  verified against `policy_v2/arity_batch_a.txt`; free-text values stay DENY. 1161 tests green. Proof of no change for 2.0.2: identical
  compiled-policy hash and 60,000-command comparisons (old vs new engine, 2.0.2 vs 2.1.0). Deployed in this order: the 8 changed `app/*` files first
  (never `config.py`), then the candidate via the runbook; code backups removed at Dio's request, policy backup `.bak-2.0.2` kept.
  VM 1 must still learn the `local` target and the new actions (`connectivity_check`, `local_info`, `packet_capture`).
  Handoff ready 2026-11-30: `policy_v2/local_target_vectors.json` (22 cases, v1+v2 signatures, dummy secret; built by `build_local_vectors.py`, checked by `tests/test_local_vectors.py`) and `docs/vm1-local-target.md`; waiting for VM 1 to run the vectors.

- [x] Phase 3 — policy versions, ceiling, profiles, admin API (2026-11-29). 1306+ tests green. INSTALLED on `/opt` with the store still
  OFF: code (17 files, old config tolerated via getattr), unit drop-in `ReadWritePaths=/var/lib/scope-enforcer`, `/var/lib/scope-enforcer`
  (750), config.py patch (only the new settings; `scope_rules_path` default untouched), `ceiling.json` (root:scope-enforcer 640), `init`
  imported standard-2 2.1.0 (active pointer) and standard-1 1.0.0. VM 1 tests passed after the code step. Step 7 done 2026-11-29:
  `ADMIN_API_SECRET` written by Dio, `POLICY_STORE_ENABLED=true`, service restarted, loads standard-2 2.1.0, `/admin/v1` mounted (403 from any
  IP except 192.168.140.1, then 401 without the admin token). Full admin cycle tested from VM 1 on 2026-11-29 (validate, upload, dry-run, activate, rollback, audit) with the demo profile `custom-demo` 1.0.0 (`policy_v2/profiles/custom-demo.json`, built by `build_custom_demo.py`, Standard 2 tightened); active again: standard-2. Phase 3 backups on `/opt` removed at Dio's request. Step 8 done 2026-11-29 after Dio confirmed VM 1 accepts auth v1 and v2: `AUTH_VERSION_ISSUE=2` set, service restarted (active, `/health` 200); ALLOW now carries `auth_version: 2` bound to `profile_id` and `policy_sha256`. Rollback: set it back to 1 and restart.
  Profiles `standard-1` (1.0.0) and `standard-2` (2.1.0, decisions identical to candidate 2.1.0: 80,000-command comparison, 0
  differences) built by `policy_v2/build_profiles.py`; ceiling derived from Standard 2 (target space 192.0.2.1 and 10.99.99.1,
  patterns allow-listed, forbidden tools). Source coverage: 91.5% of rules have a verified source, but 0% have a verified source
  for the DECISION (the researcher still has to fill them). Install runbook: `docs/deploy-policy-store.md`.

- [x] Phase 4 — human approval of WARNING (2026-11-29), CODE INSTALLED on `/opt` (8 files + manual config patch), FEATURE ENABLED 2026-11-30. Install order steps 3-5 of `docs/deploy-approval.md` done: `APPROVAL_API_SECRET` on both sides (64 chars, identical fingerprint, differs from the 3 other secrets), `APPROVAL_ENABLED=true`, VM 1 feature on. Step 4 checks (`/approve` 401 without token / with validation token / with admin token, WARNING carries `approvable: true`, approvals folder exists) and the step 5 full flow (WARNING -> Continue -> approval -> Execute, second approval 409, Edit = new validation) were reported as passing by Dio; Claude did not see the raw outputs (VM 2 terminal cannot paste). Rollback: `APPROVAL_ENABLED=false` + restart, and turn the VM 1 feature off. 1351 tests green (44 new in `tests/test_approval.py`).
  60,000-command comparison feature off vs on: 0 differences in decisions, risk, reasons (only `approvable` is added on WARNING).
  VM 1 must come first (see `docs/deploy-approval.md`); v3 verifier on VM 1 must REJECT unknown versions.

Open: batch B (19 research tools) needs `--help` evidence per tool and `--opt=value` support; reasons of the older parameter messages still contain counts/limits (not changed); `NOT_APPROVABLE_CODES` stays empty by decision (2026-11-30, see 5c); no duration risk factor yet; VM 1 still has to run the `local` vectors (`docs/vm1-local-target.md`).
