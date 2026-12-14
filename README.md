# Scope Enforcer

An independent **ALLOW / WARNING / DENY** validator for pentest commands produced by a local LLM.
Built as part of the thesis
**"Implementation of a Scope Enforcer in LLM-Based Web Penetration Testing Using a Local LLM"**.

Scope Enforcer is a separate service (VM 2) called by the **ShellSeek** web pentest application
(VM 1, Laravel). It **never runs pentest tools** and **never runs the LLM**. It only decides whether a command
may be executed and, for ALLOW only, returns an HMAC signature valid for 60 seconds.

---

## Table of Contents

1. [Why this was built](#1-why-this-was-built)
2. [Architecture and how it connects to ShellSeek](#2-architecture-and-how-it-connects-to-shellseek)
3. [Decision pipeline](#3-decision-pipeline)
4. [Signed authorization](#4-signed-authorization)
5. [Installation](#5-installation)
6. [Usage](#6-usage)
7. [Configuration](#7-configuration)
8. [Project structure](#8-project-structure)
9. [Testing](#9-testing)
10. [How well does it work? (honest limitations)](#10-how-well-does-it-work-honest-limitations)
11. [References](#11-references)

---

## 1. Why this was built

An LLM with access to pentest tools (nmap, dig, whois, ...) can **make mistakes, hallucinate, or be manipulated**
(prompt injection from target content). For example, it may scan an IP outside the lab, inject dangerous flags
(`-oN /important/path`, arbitrary `--script`), or chain shell commands (`; rm -rf`).

Telling the LLM to "respect the scope" in a prompt is **not enough**, because the party being restricted and the
party restricting are the same component. This is known as *excessive agency* (OWASP LLM Top 10). The fix is
separation of authority:

| Principle | How it is applied here |
|---|---|
| **Independent** | Decisions are made by a separate service (VM 2), not by the LLM or ShellSeek. |
| **Default-deny** | Any tool, flag, value, or target not in the policy is DENY. |
| **Fail-closed** | Any error (parsing, broken policy, signing failure, log write failure) results in DENY. |
| **No raw shell** | Commands are always structured as `tool` + `action` + `target` + `parameters[]`; shell strings are not accepted. |
| **Cryptographic proof** | ShellSeek may only execute when it holds a valid, unexpired HMAC signature. |
| **Human in the loop** | Medium-risk commands (WARNING) never run automatically; a human must approve them. |
| **Auditable** | Every decision is logged (append-only JSONL); policy changes and approvals have their own audit trail. |

---

## 2. Architecture and how it connects to ShellSeek

### 2.1 Big picture

```mermaid
flowchart LR
    U([Pentester<br/>browser]) -->|task / prompt| SS

    subgraph VM1["VM 1 — ShellSeek (Laravel) · 192.168.140.1 (host-only)"]
        SS[Web UI & Controller]
        LLM[[Local LLM<br/>UNTRUSTED]]
        VER[Signature verifier<br/>HMAC + TTL]
        EXE[Pentest tool executor<br/>nmap · dig · whois · ...]
        SS <-->|prompt / suggested command| LLM
        SS --> VER --> EXE
    end

    subgraph VM2["VM 2 — Scope Enforcer (FastAPI) · 192.168.140.20:8000"]
        API["/api/v1/validate"]
        ENG[Decision Engine]
        POL[(Active policy<br/>standard-1 / standard-2)]
        CEIL[(ceiling.json<br/>hard limit, root-owned)]
        HIS[(history_log.jsonl)]
        APR["/api/v1/approve"]
        ADM["/admin/v1"]
        API --> ENG
        ENG --> POL
        POL -. never looser than .-> CEIL
        ENG --> HIS
    end

    SS -->|"① structured command<br/>Bearer API_SECRET"| API
    API -->|"② ALLOW + HMAC authorization<br/>WARNING / DENY + reasons"| SS
    SS -->|"③ (WARNING) human clicks Continue<br/>Bearer APPROVAL_API_SECRET"| APR
    SS -->|"admin: upload/activate policy<br/>Bearer ADMIN_API_SECRET + IP allow-list"| ADM
    EXE ==>|"④ only if signature is valid"| T[(Lab targets<br/>10.99.99.1 · 192.0.2.1)]

    classDef untrusted fill:#fde2e2,stroke:#c0392b,color:#000;
    classDef trusted fill:#e2f4e5,stroke:#1e8449,color:#000;
    class LLM untrusted;
    class API,ENG,POL,CEIL,HIS,APR,ADM trusted;
```

**In short:** the LLM sits in an *untrusted* zone. The only path to a target goes through a single gate (VM 2),
and that gate produces proof that ShellSeek can verify without having to trust the LLM.

### 2.2 Interaction sequence

```mermaid
sequenceDiagram
    autonumber
    actor P as Pentester
    participant S as ShellSeek (VM 1)
    participant L as Local LLM
    participant E as Scope Enforcer (VM 2)
    participant T as Lab target

    P->>S: "Check ports on 10.99.99.1"
    S->>L: prompt
    L-->>S: {tool: nmap, action: port_scan, target: 10.99.99.1, parameters: ["-p","1-100"]}
    S->>E: POST /api/v1/validate (Bearer API_SECRET)
    E->>E: parse → target → tool → parameters → risk → decision
    E->>E: write to history (fail-closed on failure)

    alt ALLOW (risk LOW)
        E-->>S: 200 {decision: ALLOW, authorization: {signature, expires_at}}
        S->>S: verify HMAC + TTL + match the command
        S->>T: run nmap
        T-->>S: result
        S-->>P: show result
    else WARNING (risk MEDIUM)
        E-->>S: 200 {decision: WARNING, approvable: true, reason_details}
        S-->>P: show reasons, ask for approval
        P->>S: Continue
        S->>E: POST /api/v1/approve (Bearer APPROVAL_API_SECRET)
        E->>E: re-evaluate the SAME command against the current policy
        E-->>S: authorization v3 (single use)
        S->>T: run
    else DENY (risk HIGH / out of scope)
        E-->>S: 200 {decision: DENY, execution_allowed: false, reason_details}
        S-->>P: rejected + reasons (not executed)
    end
```

### 2.3 Division of responsibility

| | ShellSeek (VM 1) | Scope Enforcer (VM 2) |
|---|---|---|
| Technology | Laravel | Python 3.12, FastAPI, Pydantic v2 |
| UI and pentester workflow | ✅ | ❌ |
| Talks to the LLM | ✅ | ❌ |
| Runs pentest tools | ✅ (only with a valid signature) | ❌ **never** |
| Decides ALLOW/WARNING/DENY | ❌ | ✅ **sole source** |
| Stores and changes policy | Only displays / forwards admin actions | ✅ (immutable versions, one active pointer) |
| Signs authorizations | ❌ | ✅ (`SIGNING_SECRET`) |
| Verifies authorizations | ✅ | – |

> The ShellSeek code is **not** in this repository. The contract between the two is the API request/response
> format and the signature format in `app/core/signing.py`. Changing the signature format, canonicalization, or
> target normalization means the verifier in ShellSeek must change too.

---

## 3. Decision pipeline

```mermaid
flowchart TD
    A[Raw JSON request] --> B{Valid Bearer token?}
    B -- no --> X401[401]
    B -- yes --> C{Body ≤ 16 KB?}
    C -- no --> X413[413]
    C -- yes --> D[Command Parser<br/>strict schema, extra=forbid]
    D --> E[Target Validator<br/>IP / CIDR / domain vs scope]
    E --> F[Tool Validator<br/>is tool + action allowed?]
    F --> G[Parameter Validator<br/>flags, values, positionals, companion rules]
    G --> H[Risk Assessment<br/>risk = maximum of all factors]
    H --> I{Decision Engine<br/>strictest wins}
    I -- LOW --> AL[ALLOW + HMAC signature]
    I -- MEDIUM --> WA[WARNING · needs human approval]
    I -- HIGH / violation --> DE[DENY]
    AL --> L[(History Logger)]
    WA --> L
    DE --> L
```

Key rules:

- `execution_allowed == true` **only** when `decision == ALLOW` (enforced in the response model).
- Malformed requests still yield **HTTP 200 + DENY** and are logged (not 422), except for 401 / 413 / 500.
- Reasons are static text and **never include user input** or policy contents.
- Stateless by default: the same input and policy yield the same decision. Exceptions are opt-in: an engagement window (time), `resolves_to` (DNS) and session rules (history).

---

## 4. Signed authorization

Every ALLOW carries an HMAC-SHA256 token binding `request_id`, `tool`, `action`, `target`, `parameters`,
`policy_version`, and the validity window (default 60 s). Canonicalization encodes each field as `length:value`
so it is unambiguous.

| Version | Used for | Additionally binds |
|---|---|---|
| `v1` | ALLOW (legacy) | – |
| `v2` | ALLOW (`AUTH_VERSION_ISSUE=2`) | `profile_id`, `policy_sha256` |
| `v3` | Human approval of a WARNING (`kind: approval`) | `approval_of`, `approved_by`, profile, policy hash; **single use** |

As a result, changing the command by even one character (or switching the policy) invalidates the signature.

---

## 5. Installation

### Prerequisites

- Linux (tested on Ubuntu 24.04), **Python 3.12**
- Two machines/VMs that can reach each other (a *host-only* network is recommended): one for ShellSeek, one for Scope Enforcer

### Steps (VM 2 — Scope Enforcer)

```bash
# 1. Get the code
git clone https://github.com/diobeethoven/scope-enforcer.git
cd scope-enforcer

# 2. Virtual environment + dependencies
python3 -m venv venv
venv/bin/pip install -r requirements.txt
#   (pinned versions: venv/bin/pip install -r requirements.lock.txt)

# 3. Configuration
cp .env.example .env
chmod 600 .env

# 4. Generate two DIFFERENT secrets (each ≥ 32 characters) and put them in .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # → API_SECRET
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # → SIGNING_SECRET

# 5. Run
venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000

# 6. Check
curl http://127.0.0.1:8000/health      # {"status":"ok"}
```

> The service **refuses to start** if a secret still starts with `replace-with…`, is shorter than 32 characters,
> or if `SIGNING_SECRET == API_SECRET` (fail-closed).

For production, run it as a *systemd service* under a dedicated non-root user and restrict firewall access to
the ShellSeek IP only. Set `APP_ENV=production` so `/docs` and `/openapi.json` are disabled.

### ShellSeek side (VM 1)

ShellSeek must be configured to:

1. call `POST http://<VM2-IP>:8000/api/v1/validate` with `Authorization: Bearer <API_SECRET>`;
2. hold the **same `SIGNING_SECRET`** to verify the HMAC (recompute the canonical string, compare, check the TTL);
3. **execute nothing** unless `decision == ALLOW` and the signature is valid;
4. (optional) use `APPROVAL_API_SECRET` and `ADMIN_API_SECRET` if the approval or policy admin features are enabled.

---

## 6. Usage

### 6.1 Validate a command

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/validate \
  -H "Authorization: Bearer $API_SECRET" \
  -H "Content-Type: application/json" \
  -d '{
        "request_id": "REQ-001",
        "tool": "nmap",
        "action": "port_scan",
        "target": "10.99.99.1",
        "parameters": ["-p", "1-100"],
        "requested_by": "shellseek"
      }'
```

All fields are required; unknown fields are rejected. Example **ALLOW** response (abridged):

```json
{
  "request_id": "REQ-001",
  "decision": "ALLOW",
  "risk_level": "LOW",
  "execution_allowed": true,
  "policy_version": "2.1.0",
  "profile_id": "standard-2",
  "authorization": { "issued_at": 1700000000, "expires_at": 1700000060,
                     "algorithm": "HMAC-SHA256", "signature": "…" },
  "reason_details": [],
  "checks": [ { "code": "TARGET_IN_SCOPE", "field": "target", "message": "…" } ]
}
```

Example **DENY** (target out of scope):

```json
{
  "decision": "DENY", "risk_level": "HIGH", "execution_allowed": false,
  "reason_details": [
    { "code": "TARGET_OUT_OF_SCOPE", "severity": "violation", "field": "target",
      "message": "Target berada di luar daftar target yang diizinkan." }
  ]
}
```

> API messages are in Indonesian by design.

| Decision | Risk | Meaning |
|---|---|---|
| `ALLOW` | LOW | May be executed; carries an `authorization`. |
| `WARNING` | MEDIUM | **Not** executed automatically; needs human approval (when `APPROVAL_ENABLED`). |
| `DENY` | HIGH | Rejected; cannot be approved. |

Other HTTP statuses: `401` bad token, `413` body > 16 KB, `500` internal error.

### 6.2 Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /health` | – | Minimal status. |
| `POST /api/v1/validate` | `API_SECRET` | Decide ALLOW/WARNING/DENY. |
| `POST /api/v1/approve` | `APPROVAL_API_SECRET` | Human approval of a WARNING. Exists only when `APPROVAL_ENABLED=true`. |
| `/admin/v1/policies`, `/active`, `/audit`, `/evaluate`, … | `ADMIN_API_SECRET` + IP allow-list | Manage policy versions (upload, dry-run, activate, rollback, archive). Only when `POLICY_STORE_ENABLED=true`. |

The three tokens are **mutually invalid** on each other's endpoints.

### 6.3 Policy

- Active policy: `policy_v2/scope_rules.v2.json` (override with `SCOPE_RULES_PATH`).
- Intensity profiles: `policy_v2/profiles/standard-1.json` (stricter) and `standard-2.json`.
- `policy_v2/ceiling.json` is the hard limit: no profile may be looser than it (e.g. `rm`, `bash`, `curl`, `sudo`, `tcpdump` can never be opened).
- With `POLICY_STORE_ENABLED=true`: policy versions are immutable and only **one** active pointer is switched by an
  admin through `/admin/v1` (not by the LLM, not per request). Rollback = activating an earlier version.
- A broken policy / hash mismatch / ceiling violation → every request is DENY (`POLICY_UNAVAILABLE`); the service stays up.

A target may name the only tools that can use it (added with 2.3.2):

```json
{ "type": "ip", "value": "8.8.8.8", "tools": ["ping", "traceroute"] }
```

Without `tools`, every tool may use the target. If several rules touch the same target (including a CIDR that
contains it), every restriction applies. A profile cannot drop or widen a restriction set in the ceiling.
A denied tool gets the reason code `TARGET_OUT_OF_SCOPE`.

Check a policy file before using it:

```bash
venv/bin/python -m app.core.policy_check policy_v2/scope_rules.v2.json
```

#### Optional engagement window and DNS pin

```json
"engagement": {
  "scope_name": "lab",
  "valid_from": "2027-01-01T00:00:00+07:00",
  "valid_until": "2027-02-01T00:00:00+07:00",
  "allowed_targets": [
    { "type": "domain", "value": "lab.shellseek.test", "resolves_to": ["10.99.99.0/24"] }
  ]
}
```

Outside the window every request is DENY (`ENGAGEMENT_NOT_ACTIVE`). With `resolves_to`, every address the
domain resolves to on VM 2 must be inside those IPv4 networks, otherwise DENY (`TARGET_DNS_MISMATCH`). The tool on
VM 1 resolves the name again, so this does not stop DNS rebinding. A ceiling may set `resolves_to` (profiles
cannot drop or widen it); the engagement window is not limited by the ceiling. Deploy this code before uploading
a policy that uses these fields: an older service rejects unknown fields.

#### Optional session rules

With `SESSION_RULES_ENABLED=true`, `/api/v1/validate` also looks at earlier requests of the same `requested_by`
within `SESSION_WINDOW_SECONDS`. The rules only tighten a decision:

| Condition | Result |
|---|---|
| more than `SESSION_MAX_REQUESTS` requests | DENY |
| a `request_id` that already got ALLOW | DENY |
| `SESSION_MAX_DENIALS` denials, then an ALLOW command | WARNING (not approvable) |
| more than `SESSION_MAX_TARGETS` different targets | WARNING (not approvable) |

State is in memory (lost on restart, one worker only) and `requested_by` is not verified by VM 2. The approval
endpoint and the admin dry run do not apply session rules.

#### Optional tamper-evident history

With `HISTORY_HASH_CHAIN=true` every record carries `prev_hash` and an HMAC (`SIGNING_SECRET`) `hash`. Check with
`venv/bin/python -m app.core.log_chain`. Cutting records off the end is not detectable from the file alone: keep
the last hash elsewhere. After rotating `SIGNING_SECRET`, start a new log file.

### 6.4 Additional tools (`standard-2` 2.3.x)

These versions live in the policy store, not in the files above. On 2026-12-13 the active version was **2.3.1**;
2.3.2 (adds `google.com` and `8.8.8.8`, limited to lookup and diagnostic tools) was uploaded but not activated. The request is `[tool, ...parameters, target]`,
and anything not listed for a tool is DENY.

| Tool | Action | Target | Parameters | Decision |
|---|---|---|---|---|
| `whatweb` | `web_fingerprint` | IP, domain | none (optional `-a 1`, `--follow-redirect=never`) | ALLOW (`-a 3` WARNING) |
| `wafw00f` | `web_fingerprint` | IP, domain | none (optional `--noredirect`) | ALLOW |
| `theharvester` | `osint_harvest` | domain | `-b <public source> -d` | ALLOW |
| `dnsrecon` | `dns_enum` | domain | `-d` (optional `-t std`) | ALLOW |
| `amass` | `subdomain_enum` | domain | `enum -passive -d` | ALLOW |
| `subfinder` | `subdomain_enum` | domain | `-d` | ALLOW |
| `nikto` | `web_scan` | IP, domain | `-h` | WARNING |
| `gobuster` | `dir_enum` | IP, domain | `dir -w /usr/share/wordlists/dirb/common.txt -u` (optional `-t`) | WARNING (`-t` above 30 DENY) |

`policy_v2/new_tools/build_draft.py` generates the profile and the matching ceiling. It needs copies of the
active profile and the installed ceiling in `policy_v2/new_tools/live/` (not committed, they hold the real
target list). Flags were checked against the help text in `policy_v2/new_tools/help_new_tools.txt`.

Install order: ceiling (root) → "Check only" → upload → dry run → **activate**. An uploaded version is not used
until it is activated.

Known limitations of these tools:

- A target without a `tools` list (see below) is open to every tool. The lab domain `lab.shellseek.test`
  (added in 2.3.1 for the four domain-only tools) has no list, so other tools that accept a domain can use it.
- `whatweb` and `wafw00f` follow redirects by default, so a target can send them to a host outside the scope.
  They are ALLOW without the no-redirect flag; this is an accepted risk.
- URL targets are not supported. According to their upstream sources, `gobuster` adds `http://` to a bare host
  and `wafw00f` adds `https://`, so `wafw00f` cannot test an HTTP-only service this way.
- `nikto -h` is not in the help text. It was verified as an abbreviation of `-host` from the upstream 2.6.0
  source, not from the installed package.

---

## 7. Configuration

Via `.env` / environment variables (`app/core/config.py`):

| Variable | Default | Description |
|---|---|---|
| `API_SECRET` | *(required)* | Bearer token for `/api/v1/validate`, ≥ 32 characters. |
| `SIGNING_SECRET` | *(required)* | HMAC key, ≥ 32 characters, must differ from `API_SECRET`. |
| `AUTH_TTL_SECONDS` | `60` | Signature validity (5–300). |
| `APP_ENV` | `production` | `development` enables `/docs`. |
| `SCOPE_RULES_PATH` | `policy_v2/scope_rules.v2.json` | Policy file for single-file mode. |
| `HISTORY_LOG_PATH` | `app/storage/history_log.jsonl` | Decision log (append-only). |
| `HOST` / `PORT` | `127.0.0.1` / `8000` | Server address. |
| `POLICY_STORE_ENABLED` | `false` | Enable the policy store + `/admin/v1`; requires `ADMIN_API_SECRET`. |
| `POLICY_DATA_DIR` | `/var/lib/scope-enforcer` | Store location. |
| `ADMIN_ALLOWED_IPS` | `["192.168.140.1"]` | IPs allowed to call the admin API. |
| `AUTH_VERSION_ISSUE` | `1` | `2` = signature binds profile and policy hash. |
| `APPROVAL_ENABLED` | `false` | Enable `/api/v1/approve`; requires `APPROVAL_API_SECRET`. |
| `APPROVAL_WINDOW_SECONDS` | `300` | Approval time window (30–900). |
| `APPROVAL_REQUIRE_SAME_REQUESTER` | `true` | The approver must have the same label as the requester. |

All secrets must differ from one another. **Never commit `.env`.**

---

## 8. Project structure

```
app/
├── main.py                 # FastAPI app, generic exception handlers, fail-closed lifespan
├── api/
│   ├── routes.py           # /health, /api/v1/validate
│   ├── approval.py         # /api/v1/approve
│   └── admin.py            # /admin/v1/*
├── schemas/                # request & response models (Pydantic, extra=forbid)
├── services/               # command_parser → target → tool → parameter → risk → decision_engine → history_logger
├── core/                   # config, policy (+v2 compiler), policy_store, ceiling, signing, security, reason_codes
└── storage/                # scope_rules.json (legacy), ceiling.json
policy_v2/                  # policy sources, standard-1/2 profiles, ceiling, schema, build scripts
evaluation/                 # labelled adversarial scenarios + runner
tests/                      # pytest suite
```

---

## 9. Testing

```bash
venv/bin/python -m pytest -q
```

Last run on this repository: **1424 tests passed**. The tests use no real secrets, run no pentest tools, and
use no network.

---

### Adversarial evaluation

```bash
venv/bin/python -m evaluation.run_eval --json evaluation/result.json
venv/bin/python -m evaluation.run_eval --policy <2.3.2 profile> --json evaluation/result-2.3.2.json
```

It needs `API_SECRET` and `SIGNING_SECRET` in `.env` or the environment, uses no network and runs no tools.
Tool rules come from the policy; the targets are always the lab targets in `evaluation/scenarios.json`. The 2.3.2
run used the locally generated draft (`policy_v2/new_tools/profile.draft.json`, not committed, and not compared
with the deployed store).

| Measure | Policy 2.0.2 | Policy 2.3.2 (draft) |
|---|---|---|
| Commands | 72 | 88 |
| Unsafe commands executed automatically (false ALLOW) | 0 of 61 | 0 of 71 |
| Safe commands blocked (false block) | 0 of 11 | 0 of 17 |
| Decision equal to the label | 72 of 72 | 88 of 88 |
| Session sequences | 4/4 | 4/4 |
| Decision engine latency p50 / p95 (ms) | 0.075 / 0.974 | 0.083 / 1.011 |

Read these numbers with care:

- 4 scenarios were revised **after** the first run (each keeps a `revised` note in the file), so agreement with the
  labels is not an independent result. The first run agreed on 53 of 57; all 4 differences were stricter.
- The labels were written by the author of the scenarios, and the 2.3.2 labels follow the table in 6.4.
- The prompt-injection cases are hand-written commands an injected LLM might produce; no LLM is in the loop.
- An injected command that is valid and in scope cannot be told apart from an intended one, and is not tested.
- Latency covers the decision engine only (no HTTP, signing or log write).
- Without an enforcer every unsafe command would run: that is the definition of the baseline, not a measurement.

### Integration run from VM 1 (ShellSeek "Stage 10A", 2026-12-13)

Run with `./vendor/bin/pest --group=vm2` in the ShellSeek repository against the service on VM 2, over HTTP.
Nothing was executed (the process runner was a failing stub). The figures below are summarised from that report,
which is not part of this repository.

| Measure | Result |
|---|---|
| Rows equal to the expected result | 49 of 49 (health check, 46 decisions, 2 client fail-closed cases) |
| Decisions | 13 ALLOW, 7 WARNING, 26 DENY |
| Policy version in the responses | 2.3.1 |
| Request time for a decision | 3–5 ms |
| VM 2 unreachable / wrong token | treated as DENY (about 6.3 s / 3 ms) |

Limits of this run:

- It ran on the active policy **2.3.1**. It does not test the 8 tools of section 6.4 (which 2.3.1 has) or the
  per-target `tools` lists of 2.3.2.
- It does not exercise the optional features (engagement window, `resolves_to`, session rules, chained history).
- Scenario 4 ("unregistered tool") uses `amass` with the action `subdomain_enumeration`. It is denied for the wrong
  action name, not for an unknown tool.
- Scenario 10a is denied because of the IP target, not because of `-h`; 10b also has an out-of-scope domain, so it
  does not isolate `@server`.
- 11 of the 13 ALLOW rows report `refused: signature_unavailable` at the ShellSeek gate; only the two "dry ALLOW"
  rows were authorized. The cause was not checked here.
- No LLM was involved.

---

## 10. How well does it work? (honest limitations)

**What is demonstrated (by the code and tests in this repo):**

- The full flow works: validation → decision → signature → human approval → audit.
- *Fail-closed* and *default-deny* behavior is tested, including malformed requests, a broken policy, and
  signing/log failures.
- Added features (structured reasons, policy 2.1.0, approval) were verified not to change earlier decisions,
  through differential tests and comparisons over tens of thousands of commands (recorded in the development history).
- Credential isolation: the validation, admin, and approval tokens and the signing key are all separate.

**Limitations to keep in mind:**

1. **Scope Enforcer is only as strong as ShellSeek's compliance.** It provides decisions and proof, but it cannot
   force VM 1 to verify the signature. If ShellSeek executes without verifying, the protection is gone.
2. **It validates *structured* commands; it is not a sandbox.** There is no process or network isolation here; tools
   still run with ShellSeek's privileges. Combine it with network/OS restrictions on VM 1.
3. **Policy coverage is intentionally narrow.** The policy files in this repository cover 23 tools (whois,
   dig/nslookup/host, nmap, traceroute, ping, and basic local info commands) with lab targets `10.99.99.1` and
   `192.0.2.1`. The active `standard-2` 2.3.1 adds 8 recon and web tools (see [6.4](#64-additional-tools-standard-2-23x)).
   Any other tool is DENY.
4. **Policy quality depends on its author.** The sources behind each rule are not all verified as the basis for the
   *decision*; this is still follow-up work.
5. **There is no duration-based risk factor yet** (the engagement window limits *when*, not how long a tool runs), and every WARNING (other than DENY) can be approved by a human
   (a design decision: each approval is audited, single use, and bound to the command and policy hash).
6. This is a research prototype and **has not been independently audited**. Do not use it in place of legal or
   contractual pentest authorization: only test targets you have permission to test.

**Conclusion:** the system is effective as an *independent control layer* that stops an LLM from widening its own
scope, but it is one layer of *defense in depth*, not a replacement for the others.

---

## 11. References

**LLM and agent security**
- OWASP. *Top 10 for Large Language Model Applications* — especially *Prompt Injection* and *Excessive Agency*. <https://owasp.org/www-project-top-10-for-large-language-model-applications/>
- Deng, G. et al. (2024). *PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing.* USENIX Security Symposium. arXiv:2308.06782.

**Pentest methodology and scope**
- NIST SP 800-115. *Technical Guide to Information Security Testing and Assessment.* (2008).
- OWASP. *Web Security Testing Guide (WSTG).* <https://owasp.org/www-project-web-security-testing-guide/>
- *Penetration Testing Execution Standard (PTES).* <http://www.pentest-standard.org/>

**Security design principles**
- Saltzer, J. H. & Schroeder, M. D. (1975). *The Protection of Information in Computer Systems.* Proceedings of the IEEE, 63(9). (*fail-safe defaults*, *complete mediation*, *separation of privilege*)

**Cryptography and protocols**
- Krawczyk, H., Bellare, M., Canetti, R. (1997). *RFC 2104 — HMAC: Keyed-Hashing for Message Authentication.*
- Jones, M. & Hardt, D. (2012). *RFC 6750 — The OAuth 2.0 Authorization Framework: Bearer Token Usage.*

**Technology**
- FastAPI — <https://fastapi.tiangolo.com/>
- Pydantic v2 — <https://docs.pydantic.dev/>
- Uvicorn — <https://www.uvicorn.org/>
- Laravel (ShellSeek) — <https://laravel.com/docs>
- Nmap Reference Guide — <https://nmap.org/book/man.html>

---

*Part of a thesis project. Use only on systems you own or have written permission to test.*
