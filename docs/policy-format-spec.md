# Scope Enforcer policy format (v2, `schema_version` 1)

Specification of the policy FILE that the Scope Enforcer loads, stores in versions and checks against a
ceiling. Machine-readable schema: `policy_v2/policy.schema.json` (generated from `app/core/policy_file.py`;
unknown fields are rejected). Reference profiles: `policy_v2/profiles/standard-1.json`, `standard-2.json`.

## 1. Principles

- **Default-deny.** Whatever is not listed is denied with a reason: unknown tool, action, flag, value, target.
- **Fail-closed.** An unreadable, invalid, tampered or ceiling-violating policy denies EVERY request
  (`policy_unavailable`); the service keeps running.
- **Static.** The policy is data. No LLM and no web client ever decides or changes a rule.
- **Versions are immutable.** A policy is uploaded as a new version, never edited in place. Exactly one version
  is active at a time; the active pointer is changed only by an administrator.
- **Rules are traceable.** Each rule can say where it comes from (`sources`). Sources are display and audit
  only: removing them never changes a decision.

## 2. Document layout

| Key | Meaning |
|---|---|
| `meta` | Identity and version of the file (section 3) |
| `engagement` | `scope_name` and `allowed_targets` (`ip`, `cidr` not wider than /16, or `domain`); empty list = every target denied |
| `defaults` | `unknown_tool`, `unknown_flag`, `unknown_value`, `unknown_subcommand` must stay `deny` for the engine |
| `attack_scope_policy` | MITRE ATT&CK tactics in scope (`reconnaissance`, `discovery`); techniques outside them become WARNING or DENY |
| `technique_catalog` | Technique id -> `name`, `tactics`, `scope_status` (must agree with the tactics) |
| `tools` | Per tool: `kind`, `arity_verified`, `default`, `flags`, optional `subcommands`, `objects`, `object_args`, `always_deny`, `installed`, `tested_version` |
| `runtime` | `default_policy` (`DENY`), `global_rules`, `risk_policy`, `force_deny`, `actions` (compiled), `actions_pending` (NOT compiled = denied) |
| `explicit_deny_tools` | Tools denied by name with a `reason` (rm, mv, cp, chmod, kill, sudo, bash, sh, curl, wget, ...) |

A tool is active only if it appears in `runtime.actions`. Everything else (`actions_pending`) stays denied.

## 3. `meta`

| Field | Required for upload | Notes |
|---|---|---|
| `policy_version` | yes | `x.y.z`. This is the version number; unique per profile; bound into the signed authorization |
| `profile_id` | yes | `^[a-z0-9][a-z0-9_-]{0,31}$`: `standard-1`, `standard-2`, `custom`, ... |
| `schema_version` | yes | `1` |
| `created_at` | yes | ISO 8601, e.g. `2026-11-29T12:00:00Z` |
| `created_by` | yes | Who prepared the file (the server also records the uploader in the audit trail) |
| `description` | yes | Free text, display only |
| `parent_version` | no | Where this was derived from, e.g. `standard-2:2.1.0` |
| `attack_version`, `attack_spec_version`, `scope`, `decision_precedence` | yes | `decision_precedence` must be `["deny","warning","allow"]` |

`sha256` is NOT written inside the file (it would be circular). The server computes it over the exact stored bytes
and records it in the version record, the active pointer and the audit trail.

## 4. Flags (`tools.<tool>.flags.<flag>`)

| Field | Meaning |
|---|---|
| `arity` | `0` (no value), `1` (one separate value token), `"target"` (the value is the target, must be last), `"deny"` (cannot be expressed safely) |
| `category` | `allow`, `warning` or `deny` |
| `reason` | One Indonesian sentence shown to the user |
| `techniques` | ATT&CK technique ids (must exist in `technique_catalog`) |
| `source` | Legacy single reference (display only) |
| `sources` | Structured sources (section 6) |
| `numeric` | `{allow_max, warning_max}` (ALLOW up to `allow_max`, WARNING up to `warning_max`, DENY above) or `{direction: "min", allow_min, warning_min}` (smaller values are more aggressive; decimals allowed) |
| `values` | Known values and their category; any other value is DENY |
| `port_list` | `{max_ports, warning_max_ports}` for port lists such as `nmap -p` |
| `pattern` | The value must fully match this regex, otherwise DENY. Only patterns present in the ceiling are accepted |
| `free_text` | `true` lets a free value take the flag's own category (never ALLOW for unverified tools) |

A flag with value rules (`numeric`, `values`, `port_list`) is decided by the value. A flag with no rule for its
value uses `defaults.unknown_value` (`deny`): free text is never accepted silently. Options and values are separate
tokens (`-p 80`, not `-p80`).

## 5. Actions (`runtime.actions.<tool>.<action>`)

`target_types` (`ip`, `cidr`, `domain`, or `local`), `base_risk`, `max_duration_seconds`, and optionally
`required_options`, `required_any_of` (at least one option of each group), `max_positional` with a `positional`
rule (`pattern`, `category`, `deny_values`), `companion_rules` (an option that is only safe together with a limiting
option), `bundled_flags` (`-tuln` read as `-t -u -l -n`, only if every letter is a known arity-0 flag).

`local` is a sentinel target (`"local"`) for tools that only inspect the local host. It is valid only for actions
whose `target_types` is `["local"]`, and it can never be an allowed target. The API target is never part of
`parameters`.

Decision = the strictest of: flag/value rules, ATT&CK scope, `force_deny`, unverified arity (`deny`), the risk
mapping (`LOW` allow, `MEDIUM` warning, `HIGH` deny). `execution_allowed` is true only for ALLOW.

## 6. Sources

```json
{"type": "tool_doc", "ref": "policy_v2/arity_batch_a.txt", "note": "flag exists in --help ping (iputils 20240905)",
 "verified": true, "supports": "existence"}
```

| Field | Values |
|---|---|
| `type` | `tool_doc`, `mitre_attack`, `standard`, `journal`, `design_decision` |
| `ref` | The reference (URL, file, ATT&CK id, standard number, citation) |
| `note` | What it backs, in one sentence |
| `verified` | `true` ONLY if the reference was actually checked against the cited source |
| `supports` | `existence` (the flag exists), `arity`, or `decision` (backs the decision itself, default) |

References that cannot be proven from local material must use `design_decision` or `verified: false`; never invent
a reference. The validation report gives coverage: `rules_with_verified_source` (any verified source),
`rules_with_verified_decision_source` (a verified source that backs the DECISION), and the rules still lacking one.

## 7. Versions, archive, one active

- A version is `(profile_id, policy_version)`. Uploading an existing pair is `409`; files are never overwritten.
- States: `inactive`, `active`, `archived`, `trashed`. The active version cannot be archived or deleted.
  Soft delete is allowed only for versions that were never active (the file moves to `trash/`, its hash stays in the audit trail).
- Activation loads and verifies the new version completely before the pointer changes; if that fails the old
  version stays active. A request carries `expected_active`; if the active version changed meanwhile the answer is `409`.
- Rollback is the activation of a version that was active before; the audit trail records it as `rollback`.
- Every operation appends one line to the audit trail (`audit/history.jsonl`, append-only).

## 8. Ceiling

`ceiling.json` is owned by root and cannot be changed through the API. It is derived from the tested Standard 2.
A profile is accepted only if it is nowhere looser than the ceiling: every flag decision at least as strict, numeric
limits not above, enum values a subset, regexes identical, required options kept, targets inside the ceiling's
target space, no tool beyond the ceiling's tools, and no allowance for the forbidden tools (rm, mv, cp, chmod, kill,
sudo, bash, sh, curl, wget, tcpdump). A rule the profile omits is stricter (denied). The check runs on upload, on
activation and every time the active profile is loaded.

## 9. Upload limits

Maximum size `ADMIN_MAX_UPLOAD_BYTES` (default 2 MB); JSON object only; duplicate keys, NaN/Infinity, unknown
fields and excessive nesting are rejected; every `pattern` must be one of the ceiling's patterns and at most
200 characters (checked before any regex is compiled).

## 10. Minimal example of a custom rule change

Start from `standard-2.json`, change `meta` (`profile_id: "custom"`, a new `policy_version`, description) and tighten:

```json
"-p": {"arity": 1, "category": "allow", "reason": "menentukan port yang dipindai", "techniques": ["T1595.001"],
       "port_list": {"max_ports": 20, "warning_max_ports": 200}}
```

Upload it with `POST /admin/v1/policies/validate` first: the report lists schema errors, ceiling violations, source
coverage and a diff against the active version.
