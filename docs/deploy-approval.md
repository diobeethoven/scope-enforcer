# Installing the approval feature (Phase 4): safe order and rollback

Everything is manual; nothing is installed by the build. The feature stays OFF until step 4.
The dev `config.py` is NEVER copied to `/opt` (patch by hand, step 2).

Lesson from the auth v2 incident: VM 1 must be ready BEFORE VM 2 can emit the new format.

| # | Machine | Action | Check | Rollback |
|---|---|---|---|---|
| 1 | VM 1 | Install the VM 1 code that understands `approvable`, `/api/v1/approve` and `auth_version: 3` (feature OFF). Its verifier must REJECT unknown versions. | VM 1 tests incl. v3 vectors pass | restore the VM 1 code |
| 2 | VM 2 | Back up, then copy ONLY: `app/core/approval_store.py`, `app/api/approval.py`, `app/core/signing.py`, `app/core/security.py`, `app/core/reason_codes.py`, `app/schemas/response_schema.py`, `app/api/routes.py`, `app/main.py`. Patch `/opt/.../app/core/config.py` by hand (block below). Restart. `APPROVAL_ENABLED` is not set. | `/health` 200; `/api/v1/validate` unchanged; `POST /api/v1/approve` = 404 | copy the backups back, restart |
| 3 | both | `openssl rand -hex 32` -> `APPROVAL_API_SECRET=` in the VM 2 `.env` (via `sudoedit`, never print it); store the same value on VM 1 (mode 600). Must differ from the other secrets. | `wc -c` = 64 on both | delete the line |
| 4 | VM 2 | `APPROVAL_ENABLED=true`, restart | `/approve` without token = 401; with the validation or admin token = 401; a WARNING from `/validate` has `approvable: true`; `/var/lib/scope-enforcer/approvals/` is created (owner `scope-enforcer`) | `APPROVAL_ENABLED=false`, restart (open records are ignored) |
| 5 | VM 1 | Turn the approval feature on | full flow: WARNING -> Continue -> approval -> Execute; second approval = 409; Edit = new validation | turn the VM 1 feature off |

The unit already allows `ReadWritePaths=/var/lib/scope-enforcer`, so the approvals folder needs no unit change.

## Minimal `config.py` patch for `/opt` (add to the `Settings` class; add the checks in `secrets_must_differ`)

Add the fields `approval_enabled`, `approval_api_secret`, `approval_data_dir`, `approval_window_seconds`,
`approval_require_same_requester` and the `APPROVAL_API_SECRET` checks exactly as in the dev
`app/core/config.py` (search for "Human approval of WARNING decisions" and "APPROVAL_API_SECRET"), and add
`"approval_data_dir"` to the `make_absolute` validator list. Use `diff` against the dev file and apply only those lines.
An old config without them still works: the code reads every setting with `getattr` and the feature is simply off.
