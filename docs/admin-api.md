# Admin API `/admin/v1` (contract for the VM 1 session)

Only mounted when `POLICY_STORE_ENABLED=true`. Same listener as `/api/v1/validate` (192.168.140.20:8000, firewall
allows only VM 1). JSON in and out, `Cache-Control: no-store`.

## Authentication

- `Authorization: Bearer <ADMIN_API_SECRET>`: a token SEPARATE from the validation token. The validation token gets
  `401` on `/admin/v1`; the admin token gets `401` on `/api/v1/validate`. Missing or wrong token: `401`
  `{"error":"unauthorized"}` (identical for both cases).
- Source IP allow-list `ADMIN_ALLOWED_IPS` (default `["192.168.140.1"]`; empty list = no restriction): other source = `403`.
- Optional header `X-Admin-Actor: <label>` (`^[A-Za-z0-9_.:@-]{1,64}$`, otherwise `laravel-admin`). It is only a label
  written to the audit trail. Recommended: an opaque local id, not a user name or any secret.
- Errors: `{"error": "<code>", "detail": "<text>", ...extra}` with `400`, `401`, `403`, `404`, `409`, `413`, `422`, `500`, `503`.

## Routes

| Method and path | Purpose | Success | Errors |
|---|---|---|---|
| `GET /admin/v1/policies?profile_id=&state=` | List versions | `200 {"versions":[{profile_id, version, state, ever_active, sha256, size, created_at, created_by}]}` (`state`: `active`, `inactive`, `archived`, `trashed`) | |
| `GET /admin/v1/policies/{profile_id}/{version}` | One version | `200` record + `document` + `coverage` + `ceiling_ok` | `404`, `503` (stored file fails verification) |
| `POST /admin/v1/policies` | Upload (body = the policy file) | `201 {profile_id, version, state:"inactive", sha256, size, created_at, created_by, coverage}` | `413` too large, `422` rejected, `409` `version_exists` |
| `POST /admin/v1/policies/validate` | Check without storing | `200 {ok, sha256, size, error, errors[], ceiling_violations[], coverage, diff_vs_active}` | `413` |
| `POST /admin/v1/policies/{p}/{v}/activate` | Activate | `200 {profile_id, version, sha256, activated_by, activated_at, reason, action}` (`action`: `activate` or `rollback`) | `400`, `404`, `409` (`active_changed`, `already_active`, `not_activatable`), `422` `verification_failed` |
| `POST /admin/v1/policies/{p}/{v}/archive` | Archive (never the active one) | `200 {state:"archived"}` | `404`, `409` `is_active` |
| `POST /admin/v1/policies/{p}/{v}/trash` | Soft delete (never-active versions only) | `200 {state:"trashed"}` | `404`, `409` (`is_active`, `was_active`) |
| `GET /admin/v1/active` | Active pointer and runtime state | `200 {pointer, runtime:{state:"ok"|"unavailable", profile_id, version, sha256 | error}}` | |
| `GET /admin/v1/audit?limit=&before=` | Audit trail, newest first | `200 {entries:[{seq, ts, action, actor, result, ...}], next_before}` | |
| `GET /admin/v1/guidance` | Static guidance (own version) | `200` | |
| `POST /admin/v1/evaluate` | Dry run against any stored non-trashed version, no authorization | `200 {dry_run:true, decision, risk_level, reasons, reason_details, checks, validation, policy_version, profile_id, policy_sha256}` | `404` |

### Upload body and rejection

The body is the policy file itself (see `docs/policy-format-spec.md`); `profile_id` and `version` are read from its
`meta`. Rejection is `422`:

```json
{"error": "rejected", "detail": "Unggahan ditolak.", "reason": "ceiling",
 "errors": [], "ceiling_violations": [{"code": "TARGET_OUTSIDE", "path": "engagement.allowed_targets",
                                       "message": "target di luar ruang target ceiling"}]}
```

`reason` is one of `invalid_json`, `duplicate_key`, `schema`, `compile`, `ceiling`. A rejected upload is never stored.

### Activate body

```json
{"reason": "pakai profil ketat", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}}
```

`reason`: 1-200 characters. `expected_active` is what the admin saw (`null` only when nothing is active or the pointer is
broken). If the active version changed meanwhile: `409 active_changed` with the current one in `active`.

### Dry-run body

```json
{"profile_id": "standard-1", "version": "1.0.0",
 "command": {"tool": "nmap", "action": "service_detection", "target": "10.99.99.1", "parameters": ["-sV", "-p", "1-500"]}}
```

The answer is a decision only (no `authorization`, no `execution_allowed`). The audit trail records it as `dry_run`.

## Changes on `POST /api/v1/validate`

Added to every 200 response: `profile_id`, `policy_sha256`. When the active profile cannot be used: `DENY` with reason
`policy_unavailable: ...`, code `POLICY_UNAVAILABLE`, `policy_version: "UNKNOWN"`; `GET /health` stays `{"status":"ok"}`
in store mode. Authorization v2 (`auth_version: 2`, issued only after `AUTH_VERSION_ISSUE=2`) signs
`v2|request_id|tool|action|target|parameters|policy_version|profile_id|policy_sha256|issued_at|expires_at`, each field
as `len:value` joined with `|` (same rules as v1). VM 1 must accept both before VM 2 issues v2.

## Audit actions

`upload`, `upload_rejected`, `validate`, `activate`, `rollback`, `activate_rejected`, `activate_failed`, `archive`,
`archive_rejected`, `trash`, `trash_rejected`, `dry_run`, `init_activate`. Each line has `ts`, `action`, `actor`,
`result` (`ok`, `rejected`, `error`) and, where relevant, `profile_id`, `version`, `sha256`, `code`, `reason`.
No secret or token is ever written.
