"""
Closed list of structured reason / check codes.

Pure constants, no imports from other app modules. Messages are static
Indonesian sentences (max 160 chars). They state a RESULT only: they never
contain user input, policy contents (allowed targets, numeric limits) or
file names.

kind:
  "violation"  -> reason_details entry, causes DENY
  "warning"    -> reason_details entry, causes WARNING
  "check"      -> checks entry (a check that passed)
"""

from dataclasses import dataclass

MAX_MESSAGE_LENGTH = 160
FIELDS = ("request", "target", "tool", "action", "parameters", "risk")


@dataclass(frozen=True)
class CodeInfo:
    kind: str
    field: str
    message: str


def _v(field: str, message: str) -> CodeInfo:
    return CodeInfo("violation", field, message)


def _w(field: str, message: str) -> CodeInfo:
    return CodeInfo("warning", field, message)


def _c(field: str, message: str) -> CodeInfo:
    return CodeInfo("check", field, message)


CODES: dict[str, CodeInfo] = {
    # ---- checks that passed ----
    "REQUEST_VALID": _c("request", "Struktur permintaan valid."),
    "TARGET_IN_SCOPE": _c("target", "Target sesuai daftar target yang diizinkan."),
    "TOOL_ALLOWED": _c("tool", "Tool ada dalam daftar yang diizinkan."),
    "ACTION_ALLOWED": _c("action", "Action diizinkan untuk tool ini."),
    "TARGET_TYPE_ALLOWED": _c("target", "Tipe target diizinkan untuk action ini."),
    "PARAMETERS_ALLOWED": _c("parameters", "Parameter sesuai aturan yang diizinkan."),
    "RISK_LOW": _c("risk", "Tingkat risiko rendah."),
    # ---- violations: request ----
    "REQUEST_INVALID": _v("request", "Struktur permintaan tidak valid atau tidak dapat diproses."),
    "TARGET_FORMAT_INVALID": _v("target", "Format target tidak dikenali."),
    "FORBIDDEN_CHARACTERS": _v("request", "Permintaan mengandung karakter terlarang."),
    "TOO_MANY_PARAMETERS": _v("parameters", "Jumlah parameter melebihi batas."),
    "DECISION_FAIL_CLOSED": _v("request", "Pemeriksaan tidak dapat diselesaikan; ditolak (fail-closed)."),
    "NOT_ELIGIBLE": _v("request", "Permintaan tidak memenuhi syarat izin otomatis."),
    "SIGNING_FAILED": _v("request", "Otorisasi tidak dapat dibuat; ditolak (fail-closed)."),
    "HISTORY_LOG_FAILED": _v("request", "Pencatatan riwayat gagal; ditolak (fail-closed)."),
    # ---- violations: target / tool / action ----
    "TARGET_OUT_OF_SCOPE": _v("target", "Target berada di luar daftar target yang diizinkan."),
    "TARGET_DNS_MISMATCH": _v("target", "Hasil DNS target tidak dapat diverifikasi atau berada di luar scope."),
    "ENGAGEMENT_NOT_ACTIVE": _v("request", "Di luar masa berlaku engagement."),
    "SESSION_RATE_LIMITED": _v("request", "Terlalu banyak permintaan dalam satu jendela sesi."),
    "SESSION_REQUEST_REPLAYED": _v("request", "request_id sudah pernah dipakai dalam jendela sesi."),
    "SESSION_UNVERIFIABLE": _v("request", "Aturan sesi tidak dapat diperiksa; ditolak (fail-closed)."),
    "SESSION_REPEATED_DENIALS": _w("request", "Sesi ini berulang kali ditolak; perlu peninjauan manusia."),
    "SESSION_TARGET_SPREAD": _w("request", "Sesi ini menyentuh terlalu banyak target; perlu peninjauan manusia."),
    "TARGET_UNVERIFIABLE": _v("target", "Target tidak dapat diverifikasi terhadap kebijakan."),
    "TOOL_NOT_ALLOWED": _v("tool", "Tool tidak ada dalam daftar yang diizinkan."),
    "ACTION_NOT_ALLOWED": _v("action", "Action tidak diizinkan untuk tool ini."),
    "TARGET_TYPE_NOT_ALLOWED": _v("target", "Tipe target tidak diizinkan untuk action ini."),
    "TOOL_UNVERIFIABLE": _v("tool", "Tool tidak dapat diverifikasi terhadap kebijakan."),
    "TOOL_EXPLICITLY_DENIED": _v("tool", "Tool ditolak secara eksplisit oleh kebijakan."),
    "POLICY_UNAVAILABLE": _v("request", "Kebijakan aktif tidak tersedia; semua permintaan ditolak (fail-closed)."),
    "TOOL_ALWAYS_DENIED": _v("tool", "Tool dilarang oleh kebijakan apa pun parameternya."),
    # ---- violations: parameters ----
    "PARAM_OPTION_UNKNOWN": _v("parameters", "Terdapat opsi yang tidak dikenal."),
    "PARAM_OPTION_FORBIDDEN": _v("parameters", "Terdapat opsi yang dilarang oleh kebijakan."),
    "PARAM_OPTION_DUPLICATE": _v("parameters", "Terdapat opsi yang diberikan lebih dari sekali."),
    "PARAM_VALUE_MISSING": _v("parameters", "Terdapat opsi yang nilainya hilang."),
    "PARAM_VALUE_INVALID": _v("parameters", "Terdapat nilai opsi dengan format tidak valid."),
    "PARAM_VALUE_NOT_ALLOWED": _v("parameters", "Terdapat nilai opsi yang tidak diizinkan."),
    "PARAM_VALUE_OVER_LIMIT": _v("parameters", "Terdapat nilai opsi yang melebihi batas yang diizinkan."),
    "PARAM_POSITIONAL_NOT_ALLOWED": _v("parameters", "Argumen posisional tidak diizinkan."),
    "PARAM_REQUIRED_MISSING": _v("parameters", "Terdapat opsi wajib yang tidak ada."),
    "PARAM_SUBCOMMAND_INVALID": _v("parameters", "Subcommand wajib, harus dikenal, dan tidak dilarang."),
    "PARAM_TARGET_NOT_LAST": _v("parameters", "Opsi yang bernilai target harus menjadi parameter terakhir."),
    "PARAM_UNVERIFIABLE": _v("parameters", "Parameter tidak dapat diverifikasi terhadap kebijakan."),
    "PARAM_POSITIONAL_INVALID": _v("parameters", "Argumen posisional tidak sesuai aturan yang diizinkan."),
    "PARAM_REQUIRED_ANY_MISSING": _v("parameters", "Salah satu opsi dari sebuah kelompok wajib ada."),
    "PARAM_OBJECT_UNKNOWN": _v("parameters", "Objek perintah wajib ada dan harus dikenal."),
    "PARAM_VERB_UNKNOWN": _v("parameters", "Verb perintah tidak dikenal atau wajib ada."),
    "PARAM_VERB_FORBIDDEN": _v("parameters", "Verb perintah dilarang oleh kebijakan."),
    "PARAM_OBJECT_ARG_INVALID": _v("parameters", "Argumen objek tidak diizinkan oleh kebijakan."),
    # ---- violations: risk ----
    "RISK_HIGH": _v("risk", "Tingkat risiko tinggi melanggar batas keamanan."),
    "RISK_POLICY_BLOCKED": _v("risk", "Kebijakan tidak mengizinkan eksekusi otomatis untuk tingkat risiko ini."),
    # ---- warnings ----
    "PARAM_VALUE_NEEDS_REVIEW": _w("parameters", "Terdapat nilai opsi yang memerlukan peninjauan manusia."),
    "PARAM_OPTION_NEEDS_REVIEW": _w("parameters", "Terdapat opsi yang memerlukan peninjauan manusia."),
    "PARAM_POSITIONAL_NEEDS_REVIEW": _w("parameters", "Argumen posisional memerlukan peninjauan manusia."),
    "PARAM_SUBCOMMAND_NEEDS_REVIEW": _w("parameters", "Subcommand memerlukan peninjauan manusia."),
    "PARAM_VERB_NEEDS_REVIEW": _w("parameters", "Verb atau objek perintah memerlukan peninjauan manusia."),
    "PARAM_COMPANION_NEEDS_REVIEW": _w("parameters", "Opsi ini perlu dibatasi opsi lain; tanpa itu memerlukan peninjauan."),
    "RISK_MEDIUM": _w("risk", "Tingkat risiko sedang memerlukan peninjauan manusia."),
}


def severity_of(code: str) -> str | None:
    info = CODES.get(code)
    return info.kind if info and info.kind in ("violation", "warning") else None


# WARNING reason codes a human may NOT approve. Every command warning means
# "needs human review". Add a code here to make such a WARNING non-approvable (approvable=false and
# /api/v1/approve answers not_approvable). Never contains violation codes (those are DENY).
# Session warnings are not approvable: /api/v1/approve evaluates the command without session state, so it
# could not confirm them. The block ends when the session window has passed.
NOT_APPROVABLE_CODES: frozenset[str] = frozenset({"SESSION_REPEATED_DENIALS", "SESSION_TARGET_SPREAD"})
