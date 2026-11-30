# Response contract: `POST /api/v1/validate`

HTTP 200 for ALLOW, WARNING and DENY (401/413/500 unchanged). Existing fields are unchanged:
`request_id`, `decision`, `risk_level`, `execution_allowed`, `reasons`, `validation`, `policy_version`,
`authorization` (ALLOW only).

## Fields added by the policy store (additive)

`profile_id` (which profile decided; `"legacy"` when the policy store is off) and `policy_sha256` (sha256 of the policy
file, `null` if it cannot be read). Authorization format v2 (`authorization.auth_version: 2`) binds both to the signature;
v1 tokens keep their exact shape (no `auth_version` key). When no policy can be used every request is DENY with the
reason code `POLICY_UNAVAILABLE` and `policy_version: "UNKNOWN"`.

## Field added by the approval feature (additive, WARNING only)

`approvable` (boolean) appears ONLY on WARNING responses and ONLY when `APPROVAL_ENABLED=true`. `true` = VM 2 recorded the
WARNING as open and a human may approve it through `POST /api/v1/approve` (see `docs/approval-api.md`) within the approval
window; `false` = it cannot be approved (a non-approvable reason code, or the record could not be written). It never changes
the decision: `execution_allowed` stays `false` for every WARNING. With the feature off the key is absent and the response
is exactly as before.

## New fields (additive, display only)

Two fields are present in EVERY 200 response (empty list when not relevant). They never influence the
decision, the risk, `execution_allowed` or the signed `authorization`, and are not part of the signature.

- `reason_details`: one entry per violation (`severity: "violation"`, causes DENY) or consideration
  (`severity: "warning"`, causes WARNING). Always empty on ALLOW.
- `checks`: one entry per check that PASSED. On ALLOW it holds all checks; on DENY/WARNING only those that passed.

`code` comes from a closed list (`app/core/reason_codes.py`); `field` is one of `request`, `target`, `tool`,
`action`, `parameters`, `risk`; `message` is one Indonesian sentence (max 160 chars). Messages state a result only:
they never contain user input, allowed targets, numeric limits or file names.

`reason_details` follows `reasons` but is NOT guaranteed 1:1 (for example several schema errors in `reasons`
become one `REQUEST_INVALID`). Clients should show `reason_details` and fall back to `reasons`.

```json
{"request_id":"REQ-001","decision":"DENY","risk_level":"HIGH","execution_allowed":false,
 "reasons":["target: di luar scope yang diizinkan."],
 "validation":{"command_valid":true,"target_valid":false,"tool_valid":true,"parameters_valid":true},
 "policy_version":"2.0.2",
 "reason_details":[
  {"code":"TARGET_OUT_OF_SCOPE","severity":"violation","field":"target","message":"Target berada di luar daftar target yang diizinkan."},
  {"code":"RISK_HIGH","severity":"violation","field":"risk","message":"Tingkat risiko tinggi melanggar batas keamanan."}],
 "checks":[
  {"code":"REQUEST_VALID","field":"request","message":"Struktur permintaan valid."},
  {"code":"TOOL_ALLOWED","field":"tool","message":"Tool ada dalam daftar yang diizinkan."}]}
```

ALLOW: `"reason_details": []` and `checks` = REQUEST_VALID, TARGET_IN_SCOPE, TOOL_ALLOWED, ACTION_ALLOWED,
TARGET_TYPE_ALLOWED, PARAMETERS_ALLOWED, RISK_LOW.

## Codes

### Checks (passed)
| code | field | message |
|---|---|---|
| `REQUEST_VALID` | request | Struktur permintaan valid. |
| `TARGET_IN_SCOPE` | target | Target sesuai daftar target yang diizinkan. |
| `TOOL_ALLOWED` | tool | Tool ada dalam daftar yang diizinkan. |
| `ACTION_ALLOWED` | action | Action diizinkan untuk tool ini. |
| `TARGET_TYPE_ALLOWED` | target | Tipe target diizinkan untuk action ini. |
| `PARAMETERS_ALLOWED` | parameters | Parameter sesuai aturan yang diizinkan. |
| `RISK_LOW` | risk | Tingkat risiko rendah. |

### Violations (DENY)
| code | field | message |
|---|---|---|
| `REQUEST_INVALID` | request | Struktur permintaan tidak valid atau tidak dapat diproses. |
| `TARGET_FORMAT_INVALID` | target | Format target tidak dikenali. |
| `FORBIDDEN_CHARACTERS` | request | Permintaan mengandung karakter terlarang. |
| `TOO_MANY_PARAMETERS` | parameters | Jumlah parameter melebihi batas. |
| `DECISION_FAIL_CLOSED` | request | Pemeriksaan tidak dapat diselesaikan; ditolak (fail-closed). |
| `NOT_ELIGIBLE` | request | Permintaan tidak memenuhi syarat izin otomatis. |
| `SIGNING_FAILED` | request | Otorisasi tidak dapat dibuat; ditolak (fail-closed). |
| `HISTORY_LOG_FAILED` | request | Pencatatan riwayat gagal; ditolak (fail-closed). |
| `TARGET_OUT_OF_SCOPE` | target | Target berada di luar daftar target yang diizinkan. |
| `TARGET_UNVERIFIABLE` | target | Target tidak dapat diverifikasi terhadap kebijakan. |
| `TOOL_NOT_ALLOWED` | tool | Tool tidak ada dalam daftar yang diizinkan. |
| `ACTION_NOT_ALLOWED` | action | Action tidak diizinkan untuk tool ini. |
| `TARGET_TYPE_NOT_ALLOWED` | target | Tipe target tidak diizinkan untuk action ini. |
| `TOOL_UNVERIFIABLE` | tool | Tool tidak dapat diverifikasi terhadap kebijakan. |
| `TOOL_EXPLICITLY_DENIED` | tool | Tool ditolak secara eksplisit oleh kebijakan. |
| `POLICY_UNAVAILABLE` | request | Kebijakan aktif tidak tersedia; semua permintaan ditolak (fail-closed). |
| `TOOL_ALWAYS_DENIED` | tool | Tool dilarang oleh kebijakan apa pun parameternya. |
| `PARAM_OPTION_UNKNOWN` | parameters | Terdapat opsi yang tidak dikenal. |
| `PARAM_OPTION_FORBIDDEN` | parameters | Terdapat opsi yang dilarang oleh kebijakan. |
| `PARAM_OPTION_DUPLICATE` | parameters | Terdapat opsi yang diberikan lebih dari sekali. |
| `PARAM_VALUE_MISSING` | parameters | Terdapat opsi yang nilainya hilang. |
| `PARAM_VALUE_INVALID` | parameters | Terdapat nilai opsi dengan format tidak valid. |
| `PARAM_VALUE_NOT_ALLOWED` | parameters | Terdapat nilai opsi yang tidak diizinkan. |
| `PARAM_VALUE_OVER_LIMIT` | parameters | Terdapat nilai opsi yang melebihi batas yang diizinkan. |
| `PARAM_POSITIONAL_NOT_ALLOWED` | parameters | Argumen posisional tidak diizinkan. |
| `PARAM_REQUIRED_MISSING` | parameters | Terdapat opsi wajib yang tidak ada. |
| `PARAM_SUBCOMMAND_INVALID` | parameters | Subcommand wajib, harus dikenal, dan tidak dilarang. |
| `PARAM_TARGET_NOT_LAST` | parameters | Opsi yang bernilai target harus menjadi parameter terakhir. |
| `PARAM_UNVERIFIABLE` | parameters | Parameter tidak dapat diverifikasi terhadap kebijakan. |
| `PARAM_POSITIONAL_INVALID` | parameters | Argumen posisional tidak sesuai aturan yang diizinkan. |
| `PARAM_REQUIRED_ANY_MISSING` | parameters | Salah satu opsi dari sebuah kelompok wajib ada. |
| `PARAM_OBJECT_UNKNOWN` | parameters | Objek perintah wajib ada dan harus dikenal. |
| `PARAM_VERB_UNKNOWN` | parameters | Verb perintah tidak dikenal atau wajib ada. |
| `PARAM_VERB_FORBIDDEN` | parameters | Verb perintah dilarang oleh kebijakan. |
| `PARAM_OBJECT_ARG_INVALID` | parameters | Argumen objek tidak diizinkan oleh kebijakan. |
| `RISK_HIGH` | risk | Tingkat risiko tinggi melanggar batas keamanan. |
| `RISK_POLICY_BLOCKED` | risk | Kebijakan tidak mengizinkan eksekusi otomatis untuk tingkat risiko ini. |

### Considerations (WARNING)
| code | field | message |
|---|---|---|
| `PARAM_VALUE_NEEDS_REVIEW` | parameters | Terdapat nilai opsi yang memerlukan peninjauan manusia. |
| `PARAM_OPTION_NEEDS_REVIEW` | parameters | Terdapat opsi yang memerlukan peninjauan manusia. |
| `PARAM_POSITIONAL_NEEDS_REVIEW` | parameters | Argumen posisional memerlukan peninjauan manusia. |
| `PARAM_SUBCOMMAND_NEEDS_REVIEW` | parameters | Subcommand memerlukan peninjauan manusia. |
| `PARAM_VERB_NEEDS_REVIEW` | parameters | Verb atau objek perintah memerlukan peninjauan manusia. |
| `PARAM_COMPANION_NEEDS_REVIEW` | parameters | Opsi ini perlu dibatasi opsi lain; tanpa itu memerlukan peninjauan. |
| `RISK_MEDIUM` | risk | Tingkat risiko sedang memerlukan peninjauan manusia. |
