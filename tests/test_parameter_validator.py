import pytest

from app.core.policy import ProfileRule, get_policy
from app.schemas.command_schema import CommandRequest
from app.schemas.response_schema import Decision, RiskLevel
from app.services import parameter_validator
from app.services.command_parser import ParsedCommand
from app.services.parameter_validator import validate_parameters

POLICY = get_policy()
NMAP = POLICY.allowed_tools["nmap"].profiles["service_detection"]
WHOIS = POLICY.allowed_tools["whois"].profiles["domain_lookup"]

ALLOW, WARNING, DENY = Decision.ALLOW, Decision.WARNING, Decision.DENY
LOW, MEDIUM, HIGH = RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH


def command(params):
    # model_construct melewati schema/parser: sengaja, untuk menguji
    # bahwa validator tidak bergantung pada lapisan sebelumnya.
    request = CommandRequest.model_construct(
        request_id="REQ-001", tool="nmap", action="service_detection",
        target="192.168.100.50", parameters=list(params), requested_by="laravel-app",
    )
    return ParsedCommand(request, "ip", "192.168.100.50")


def run(params, profile=NMAP):
    return validate_parameters(command(params), profile)


def ports(n):
    return ",".join(str(p) for p in range(1, n + 1))


def joined(result):
    return " ".join(result.reasons)


def custom_profile(mutate):
    data = NMAP.model_dump(mode="json")
    mutate(data)
    return ProfileRule.model_validate(data)


# ---------- ALLOW ----------

@pytest.mark.parametrize("params", [
    ["-sV"],
    ["-sV", "-p", "80,443"],
    ["-p", "80,443", "-sV"],
    ["-sV", "-T", "3"],
    ["-sV", "-p", "80", "-T", "1"],
], ids=["basic", "dengan-port", "urutan-berbeda", "dengan-timing", "port-dan-timing"])
def test_allowed_parameters(params):
    result = run(params)
    assert result.decision == ALLOW
    assert result.risk_level == LOW
    assert result.reasons == ()
    assert result.valid


def test_allow_returns_paired_options_and_duration():
    result = run(["-sV", "-p", "80,443"])
    assert result.options == (("-sV", None), ("-p", "80,443"))
    assert result.max_duration_seconds == 300


# ---------- batas port ----------

@pytest.mark.parametrize("value,decision,risk", [
    ("80", ALLOW, LOW),
    ("80,443", ALLOW, LOW),
    (ports(10), ALLOW, LOW),
    ("1-10", ALLOW, LOW),
    ("80,80,80", ALLOW, LOW),
    (ports(11), WARNING, MEDIUM),
    ("1-11", WARNING, MEDIUM),
    ("1-100", WARNING, MEDIUM),
    ("1-101", DENY, HIGH),
    ("1-65535", DENY, HIGH),
])
def test_port_limits(value, decision, risk):
    result = run(["-sV", "-p", value])
    assert result.decision == decision
    assert result.risk_level == risk


@pytest.mark.parametrize("value", [
    "0", "65536", "99999", "abc", "80,", ",80", "80,,443", "-", "1-", "-80",
    "1-2-3", "100-1", "80;id", "T:80", "8 0", "\u0668\u0660",
])
def test_invalid_port_values_denied(value):
    result = run(["-sV", "-p", value])
    assert result.decision == DENY
    assert not result.valid


# ---------- enum -T ----------

@pytest.mark.parametrize("value,decision,risk", [
    ("1", ALLOW, LOW),
    ("2", ALLOW, LOW),
    ("3", ALLOW, LOW),
    ("4", WARNING, MEDIUM),
    ("5", DENY, HIGH),
    ("insane", DENY, HIGH),
    ("0", ALLOW, LOW),   # kebijakan v2: 0 (paranoid) aman
    ("3 ", DENY, HIGH),
    ("", DENY, HIGH),
])
def test_timing_values(value, decision, risk):
    result = run(["-sV", "-T", value])
    assert result.decision == decision
    assert result.risk_level == risk


def test_warning_is_valid_but_not_allow():
    result = run(["-sV", "-T", "4"])
    assert result.decision == WARNING
    assert result.valid
    assert result.options == (("-sV", None), ("-T", "4"))


# ---------- opsi terlarang ----------

@pytest.mark.parametrize("option", [
    "-oN", "-oX", "-oG", "-oA", "-iL", "-iR", "--resume", "--script-args-file",
])
def test_denied_options(option):
    result = run(["-sV", option])
    assert result.decision == DENY
    assert result.risk_level == HIGH
    assert option in joined(result)


def test_denied_option_with_value_is_denied():
    assert run(["-sV", "--script", "vuln"]).decision == DENY
    assert run(["-sV", "--script", "brute"]).decision == DENY
    assert run(["-sV", "-oN", "/tmp/hasil.txt"]).decision == DENY
    assert run(["-sV", "-iL", "targets.txt"]).decision == DENY


def test_script_value_decides():
    # Kebijakan v2: nilai menentukan (kategori per-nilai), nilai di luar daftar DENY.
    assert run(["-sV", "--script", "banner"]).decision == ALLOW
    assert run(["-sV", "--script", "default"]).decision == WARNING
    assert run(["-sV", "--script", "tidak-ada"]).decision == DENY


def test_warning_flags_from_research_policy():
    # -A: kategori warning pada kebijakan v2 (bukan DENY).
    result = run(["-sV", "-A"])
    assert result.decision == WARNING
    assert result.valid


def test_deny_clears_parsed_options():
    result = run(["-sV", "-iR"])
    assert result.decision == DENY
    assert result.options == ()


# ---------- opsi tidak dikenal ----------

@pytest.mark.parametrize("params", [
    ["-sV", "-Q"],
    ["-sV", "-sQ"],
    ["-sV", "-p80"],
    ["-sV", "-T4"],
    ["-sV", "--top-ports=10"],
    ["-sV", "--"],
    ["-sV", "-"],
], ids=["Q", "sQ", "p-gabung", "T-gabung", "long-equals", "double-dash", "single-dash"])
def test_unknown_options_denied(params):
    result = run(params)
    assert result.decision == DENY
    assert "opsi tidak dikenal" in joined(result)


# ---------- argumen posisional / target tambahan ----------

@pytest.mark.parametrize("params", [
    ["-sV", "192.168.100.51"],
    ["192.168.100.51"],
    ["-sV", "-p", "80", "extra"],
    ["-sV", "example.com"],
])
def test_positional_arguments_denied(params):
    result = run(params)
    assert result.decision == DENY
    assert "posisional" in joined(result)


# ---------- shell metacharacters (melewati parser) ----------

@pytest.mark.parametrize("params", [
    ["-sV;id"],
    ["$(id)"],
    ["-sV", "-p", "80;id"],
    ["-sV|cat"],
    ["`id`"],
    ["-sV", "&&", "id"],
    ["-sV", "-p", "80\n"],
    ["-sV", "> /tmp/x"],
], ids=["titik-koma", "subshell", "port-titik-koma", "pipe", "backtick", "and", "newline", "redirect"])
def test_shell_metacharacters_denied(params):
    assert run(params).decision == DENY


# ---------- opsi wajib / nilai hilang / duplikat ----------

@pytest.mark.parametrize("params", [[], ["-p", "80"], ["-T", "3"]])
def test_required_option_missing_denied(params):
    result = run(params)
    assert result.decision == DENY
    assert "-sV" in joined(result)


@pytest.mark.parametrize("params", [
    ["-sV", "-p"],
    ["-sV", "-T"],
    ["-sV", "-T", "-p", "80"],
])
def test_missing_option_value_denied(params):
    result = run(params)
    assert result.decision == DENY
    assert "nilai opsi hilang" in joined(result)


@pytest.mark.parametrize("params", [
    ["-sV", "-sV"],
    ["-sV", "-p", "80", "-p", "443"],
    ["-sV", "-T", "1", "-T", "2"],
])
def test_duplicate_options_denied(params):
    result = run(params)
    assert result.decision == DENY
    assert "lebih dari sekali" in joined(result)


# ---------- penggabungan keputusan ----------

def test_warning_plus_deny_is_deny():
    result = run(["-sV", "-T", "4", "-iR"])
    assert result.decision == DENY
    assert result.risk_level == HIGH


def test_multiple_warnings_stay_warning():
    result = run(["-sV", "-T", "4", "-p", "1-50"])
    assert result.decision == WARNING
    assert result.risk_level == MEDIUM
    assert len(result.reasons) == 2


# ---------- profile lain & kebijakan ----------

def test_whois_profile():
    assert run([], WHOIS).decision == ALLOW
    assert run(["-v"], WHOIS).decision == DENY
    assert run(["example.org"], WHOIS).decision == DENY


def test_policy_option_level_warning():
    profile = custom_profile(lambda d: d["options"].update(
        {"-v": {"arity": 0, "decision": "WARNING", "risk": "MEDIUM"}}))
    result = run(["-sV", "-v"], profile)
    assert result.decision == WARNING
    assert result.risk_level == MEDIUM


def test_policy_can_allow_positional_with_warning():
    profile = custom_profile(lambda d: d.update(allow_positional_arguments=True))
    result = run(["-sV", "192.168.100.51"], profile)
    assert result.decision == WARNING
    assert result.risk_level == MEDIUM


# ---------- keamanan alasan ----------

@pytest.mark.parametrize("params", [
    ["-sV", "-secretmark"],
    ["-sV", "secretmark"],
    ["-sV", "-p", "secretmark"],
    ["-sV", "-T", "secretmark"],
])
def test_reasons_do_not_echo_user_input(params):
    result = run(params)
    assert result.decision == DENY
    assert "secretmark" not in joined(result).lower()


# ---------- fail-closed ----------

@pytest.mark.parametrize("garbage", [None, {}, "nmap -sV", 123, object()])
def test_non_parsed_command_denied(garbage):
    result = validate_parameters(garbage, NMAP)
    assert result.decision == DENY
    assert result.risk_level == HIGH
    assert not result.valid


@pytest.mark.parametrize("bad_profile", [None, {}, "service_detection", 5])
def test_invalid_profile_denied(bad_profile):
    result = validate_parameters(command(["-sV"]), bad_profile)
    assert result.decision == DENY
    assert result.risk_level == HIGH


def test_internal_error_denied(monkeypatch):
    def boom(cmd, profile):
        raise RuntimeError("kesalahan internal")
    monkeypatch.setattr(parameter_validator, "_validate", boom)
    result = run(["-sV"])
    assert result.decision == DENY
    assert result.risk_level == HIGH
    assert result.options == ()
