# Approval API `POST /api/v1/approve` (contract for the VM 1 session)

Human approval of a WARNING (Phase 4). The 2026-11-23 decision "WARNING is never executed" is reversed: a WARNING holds
execution, the user sees the reasons and chooses Continue or Cancel; on Continue VM 1 asks VM 2 for an approval, VM 2
**re-evaluates the same command against the policy that is active now** and, only if it is still an approvable WARNING,
issues a signed, short-lived, single-use approval authorization. Execute / Edit / Cancel follow; Edit discards the approval
and starts a full new validation with a new `request_id`.

Nothing here loosens any rule. DENY can never be approved. `/api/v1/validate` decisions, risk and reasons are unchanged
(proved by differential tests: 0 differences over 60,000 commands with the feature on and off).

## Feature switch and settings (VM 2 `.env`)

| Setting | Default | Meaning |
|---|---|---|
| `APPROVAL_ENABLED` | `false` | Off: the route does not exist (`404`), no WARNING is recorded, `approvable` is absent. |
| `APPROVAL_API_SECRET` | none | Separate bearer token (>= 32 chars, different from `API_SECRET`, `SIGNING_SECRET`, `ADMIN_API_SECRET`). Required when enabled. |
| `APPROVAL_DATA_DIR` | `/var/lib/scope-enforcer/approvals` | Open-WARNING records and `audit.jsonl`. Already writable by the service (same sandbox path as the policy store). |
| `APPROVAL_WINDOW_SECONDS` | `300` | A WARNING can be approved this long after it was decided (30 to 900). |
| `APPROVAL_REQUIRE_SAME_REQUESTER` | `true` | `approved_by` must equal the `requested_by` of the WARNING. VM 2 cannot verify identity; it only compares the labels. |

## Authentication

`Authorization: Bearer <APPROVAL_API_SECRET>`. The validation token and the admin token get `401` here; the approval token
gets `401` on `/api/v1/validate` and `/admin/v1`. Missing or wrong token: `401 {"error":"unauthorized"}` (identical).

## Flow on `/api/v1/validate` (when enabled)

A WARNING response gains `approvable` (true/false). VM 2 writes one record per WARNING (request_id, canonical command hash,
reason codes, profile and policy hash, requested_by, created_at, expires_at, status `open`). ALLOW and DENY create nothing.
`request_id` must therefore be unique: a second WARNING with an already recorded `request_id` is returned with
`approvable: false` (use a new id for each validation).

## Request

```json
{"request_id": "<request_id of the WARNING>",
 "command": {"tool": "nmap", "action": "service_detection", "target": "10.99.99.1", "parameters": ["-sV", "-p", "1-2000"]},
 "approved_by": "<label, same character set as requested_by>",
 "acknowledged_reason_codes": ["PARAM_VALUE_NEEDS_REVIEW", "RISK_MEDIUM"]}
```

All four keys, no extra keys, body <= 16 KB. `acknowledged_reason_codes` are the `reason_details[].code` values the user was
shown on the WARNING.

## Re-evaluation (in this order; the first failure answers)

| Check | Status and `error` |
|---|---|
| Malformed body | `400 invalid_request` |
| Unknown `request_id` (also: ids of ALLOW or DENY decisions) | `404 not_found` |
| Already approved | `409 already_approved` |
| Window over (the record becomes `expired`) | `410 expired` |
| `approved_by` differs from the requester | `409 approver_mismatch` |
| Command is not valid now | `403 now_denied` |
| Command differs from the WARNING (tool, action, normalised target or parameters) | `409 command_mismatch` |
| Command is DENY under the active policy now | `403 now_denied` |
| Command is no longer a WARNING | `409 not_warning` |
| WARNING is not approvable | `403 not_approvable` |
| Reasons differ from the record or from `acknowledged_reason_codes` | `409 reasons_changed` (body has the current `reason_details`) |
| Signing failed | `503 signing_failed` |
| Store unreadable/unwritable, corrupt record, audit write failed | `503 approval_unavailable` |
| Anything else | `500 internal_error` |

A refusal never consumes the WARNING (except `expired`). If the active policy differs from the one that decided the
WARNING, the command is evaluated with the active one and `policy_changed: true` is returned and audited.
Errors never carry an `authorization`.

## Success `200`

```json
{"approved": true, "request_id": "W1", "approval_of": "W1", "kind": "approval", "approved_by": "user1",
 "expires_at": 1796000060, "policy_version": "2.1.0", "profile_id": "standard-2", "policy_sha256": "<64 hex>",
 "policy_changed": false,
 "authorization": {"issued_at": 1796000000, "expires_at": 1796000060, "algorithm": "HMAC-SHA256",
                   "signature": "<hex>", "auth_version": 3, "kind": "approval", "approval_of": "W1", "approved_by": "user1"}}
```

Single use: one record, one `open -> approved` transition under a lock; the second call is `409 already_approved`. The
token lives `AUTH_TTL_SECONDS` (60 s). VM 1 must also make it single use at its own gate (existing mechanism).

## Authorization format v3 (approval)

`auth_version: 3`, `kind: "approval"`. Canonical string: fields `v3`, `kind`, `approval_of`, `approved_by`, `tool`,
`action`, `target` (normalised), `parameters` (JSON, `ensure_ascii`, no spaces), `policy_version`, `profile_id`,
`policy_sha256`, `issued_at`, `expires_at`, each encoded `len:value` and joined with `|`; HMAC-SHA256 with the signing
secret. `request_id` is `approval_of`. Reference: `canonical_string_v3` and `verify_approval_authorization` in
`app/core/signing.py`; copy them and add vectors the same way as for v1/v2.

* ALLOW authorizations (v1, v2) are unchanged, and a v3 token never verifies as ALLOW (and vice versa).
* A VM 1 verifier that does not know v3 MUST reject it (`auth_version` other than 1/2 is invalid). It must not ignore `kind`.
* There is no silent fallback between versions.
* The verifier must check: signature over the fields above, `kind == "approval"`, `approval_of` equals the request it
  approved, `approved_by` equals the user, `profile_id`/`policy_sha256` equal the response fields, not expired, single use.

## Audit (`<APPROVAL_DATA_DIR>/audit.jsonl`, append-only, no secrets)

One JSON line per transition: `warning_created`, `approval_granted`, `approval_refused` (`result` = the error code),
`approval_expired`; with `ts`, `actor`, `request_id`, `command_sha256`, profile and policy hash (`policy_changed` on grants).
Expired records are removed a day after they expire.

## Not in this phase

* There is no "command runs long" risk factor yet (`max_duration_seconds` is only metadata); WARNINGs come from parameter
  review and `RISK_MEDIUM`. Proposed separately.
* `NOT_APPROVABLE_CODES` (`app/core/reason_codes.py`) is empty: every existing WARNING code means "needs human review".
