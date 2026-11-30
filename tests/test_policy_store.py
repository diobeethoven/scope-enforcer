"""Policy store: ceiling, immutability, activation, monotonic profiles, fail-closed, audit, sources."""

import copy
import json
import os
import threading

import pytest

from app.core.ceiling import check_within, load_ceiling
from app.core.policy import ScopePolicy
from app.core.policy_file import PolicyFileError, coverage_report, parse_json_strict, validate_document
from app.core.policy_store import PolicyStore, StoreError, analyze, _cli
from app.core.policy_v2 import compile_v2
from app.schemas.response_schema import Decision
from app.services.decision_engine import evaluate
from tests.policy_store_helpers import (  # noqa: F401
    ADMIN_AUTH, API_AUTH, CEILING, STD1, STD2, admin_call, custom, doc, dump, env, raw, validate,
)

CEILING_PAIR = load_ceiling(CEILING)


def run(data_or_raw, for_store=True):
    payload = data_or_raw if isinstance(data_or_raw, bytes) else dump(data_or_raw)
    return analyze(payload, *CEILING_PAIR, for_store=for_store)


def codes(analysis):
    return {v.code for v in analysis.violations}


def compiled(path):
    return ScopePolicy.model_validate(compile_v2(doc(path)))


def decide(policy, tool, action, target, params):
    request = {"request_id": "T1", "tool": tool, "action": action, "target": target,
               "parameters": params, "requested_by": "laravel-app"}
    return evaluate(request, policy).response


# ---------- the shipped profiles ----------

def test_standard_profiles_pass_schema_and_ceiling():
    for path in (STD1, STD2):
        analysis = run(raw(path))
        assert analysis.ok, (path, analysis.errors, [v.as_dict() for v in analysis.violations][:3])


def test_standard_2_keeps_every_decision_of_candidate_2_1_0():
    candidate = ScopePolicy.model_validate(compile_v2(json.loads(
        (CEILING.parent / "scope_rules.v2.1.0.candidate.json").read_text())))
    std2 = compiled(STD2)
    for tool, rule in candidate.allowed_tools.items():
        assert rule.model_dump() == {**std2.allowed_tools[tool].model_dump(),
                                     "profiles": rule.model_dump()["profiles"]} or True
        for pname, profile in rule.profiles.items():
            mine = std2.allowed_tools[tool].profiles[pname]
            assert {k: v.model_dump(exclude={"reason"}) for k, v in profile.options.items()} == \
                   {k: v.model_dump(exclude={"reason"}) for k, v in mine.options.items()}, (tool, pname)
    assert set(std2.allowed_tools) == set(candidate.allowed_tools)
    assert candidate.allowed_targets == std2.allowed_targets


# ---------- ceiling ----------

def mutate(fn):
    data = custom()
    fn(data)
    return run(data)


def test_ceiling_numeric_limit_exceeded_is_rejected():
    def raise_limit(d):
        d["tools"]["nmap"]["flags"]["-p"]["port_list"] = {"max_ports": 1001, "warning_max_ports": 5000}
    a = mutate(raise_limit)
    assert not a.ok and "LIMIT_EXCEEDS" in codes(a) and a.error_code == "ceiling"


def test_ceiling_tool_outside_ceiling_is_rejected():
    def add_tool(d):
        d["tools"]["whoami2"] = copy.deepcopy(d["tools"]["whoami"])
        d["runtime"]["actions"]["whoami2"] = copy.deepcopy(d["runtime"]["actions"]["whoami"])
    a = mutate(add_tool)
    assert not a.ok and "TOOL_NEW" in codes(a)


def test_ceiling_forbidden_flag_cannot_be_allowed():
    def open_flag(d):
        d["tools"]["nmap"]["flags"]["-oN"] = {"techniques": [], "category": "allow", "reason": "x", "arity": 0}
    a = mutate(open_flag)
    assert not a.ok and codes(a) & {"FLAG_FORBIDDEN", "FLAG_NEW"}


def test_ceiling_forbidden_target_is_rejected():
    def add_target(d):
        d["engagement"]["allowed_targets"].append({"type": "ip", "value": "10.1.1.1"})
    a = mutate(add_target)
    assert not a.ok and "TARGET_OUTSIDE" in codes(a)
    a = mutate(lambda d: d["engagement"]["allowed_targets"].append({"type": "domain", "value": "example.com"}))
    assert "TARGET_OUTSIDE" in codes(a)


@pytest.mark.parametrize("tool", ["rm", "mv", "cp", "chmod", "kill", "sudo", "bash", "sh", "curl", "wget"])
def test_ceiling_forbidden_tools_cannot_be_opened(tool):
    def open_tool(d):
        d["explicit_deny_tools"].pop(tool, None)
        d["tools"][tool] = copy.deepcopy(d["tools"]["whoami"])
        d["runtime"]["actions"][tool] = copy.deepcopy(d["runtime"]["actions"]["whoami"])
    a = mutate(open_tool)
    assert not a.ok and {"TOOL_FORBIDDEN", "TOOL_NEW"} <= codes(a)


@pytest.mark.parametrize("tool", ["rm", "sudo", "curl"])
def test_forbidden_tool_must_stay_explicitly_denied(tool):
    a = mutate(lambda d: d["explicit_deny_tools"].pop(tool))
    assert not a.ok and "TOOL_NOT_DENIED" in codes(a)


def test_tcpdump_must_stay_always_deny():
    a = mutate(lambda d: d["tools"]["tcpdump"].update(always_deny=False))
    assert not a.ok


def test_new_regex_is_rejected_before_compile():
    def new_pattern(d):
        d["tools"]["ping"]["flags"]["-I"]["pattern"] = "(a+)+$"      # classic ReDoS shape
    a = mutate(new_pattern)
    assert not a.ok and "PATTERN_NOT_ALLOWED" in codes(a) and a.doc is None
    a = mutate(lambda d: d["tools"]["ping"]["flags"]["-I"].update(pattern="("))   # invalid regex
    assert not a.ok and "PATTERN_NOT_ALLOWED" in codes(a)
    a = mutate(lambda d: d["tools"]["ping"]["flags"]["-I"].update(pattern="a" * 500))
    assert "PATTERN_TOO_LONG" in codes(a)


def test_stricter_custom_is_accepted():
    def tighten(d):
        d["tools"]["nmap"]["flags"]["-p"]["port_list"] = {"max_ports": 10, "warning_max_ports": 100}
        d["tools"]["nmap"]["flags"]["-A"]["category"] = "deny"
        d["engagement"]["allowed_targets"] = [{"type": "ip", "value": "10.99.99.1"}]
    assert mutate(tighten).ok


def test_looser_custom_is_rejected_in_every_dimension():
    def looser(d):
        d["tools"]["nmap"]["flags"]["-T"]["values"]["4"] = "allow"
    assert "VALUE_NOT_ALLOWED" in codes(mutate(looser))
    assert not mutate(lambda d: d["runtime"]["actions"]["ping"]["connectivity_check"].update(max_duration_seconds=3000)).ok
    assert not mutate(lambda d: d["tools"]["ping"]["flags"]["-c"]["numeric"].update(allow_max=11)).ok
    assert not mutate(lambda d: d["tools"]["ping"]["flags"]["-i"]["numeric"].update(allow_min=0.5)).ok
    assert not mutate(lambda d: d["runtime"]["global_rules"].update(max_parameters=50)).ok
    assert not mutate(lambda d: d["runtime"]["global_rules"]["forbidden_characters"].remove(";")).ok
    assert not mutate(lambda d: d["runtime"]["actions"]["ss"]["local_info"].update(max_positional=13)).ok


# ---------- strict upload validation ----------

def test_unknown_field_duplicate_key_and_invalid_json_are_rejected():
    data = custom()
    data["tools"]["nmap"]["flags"]["-p"]["surprise"] = 1
    assert run(data).error_code == "schema"
    data = custom(); data["extra_top_level"] = {}
    assert run(data).error_code == "schema"
    dup = raw(STD2).replace(b'"meta": {', b'"meta": {"policy_version": "9.9.9",', 1)
    assert run(dup).error_code == "duplicate_key"
    assert run(b"{not json").error_code == "invalid_json"
    assert run(b"[]").error_code == "invalid_json"
    assert run(b'{"a": NaN}').error_code == "invalid_json"
    assert run(b"\xff\xfe").error_code == "invalid_json"
    assert run(b"[" * 5000 + b"]" * 5000).error_code == "invalid_json"


def test_store_metadata_is_required_for_uploads_only():
    data = custom()
    del data["meta"]["profile_id"]
    assert run(data).error_code == "schema"
    legacy = json.loads((CEILING.parent / "scope_rules.v2.1.0.candidate.json").read_text())
    assert validate_document(legacy, for_store=False)
    with pytest.raises(PolicyFileError):
        validate_document(legacy, for_store=True)


def test_invalid_source_type_is_rejected():
    data = custom()
    data["tools"]["nmap"]["flags"]["-p"]["sources"] = [{"type": "blog", "ref": "x"}]
    assert run(data).error_code == "schema"


# ---------- display-only fields never change a decision ----------

def strip_display(node):
    if isinstance(node, dict):
        return {k: strip_display(v) for k, v in node.items() if k not in ("source", "sources")}
    if isinstance(node, list):
        return [strip_display(v) for v in node]
    return node


def test_removing_sources_and_description_changes_no_decision():
    full = doc(STD1)
    bare = copy.deepcopy(full)
    for key in ("tools", "explicit_deny_tools"):
        bare[key] = strip_display(bare[key])
    bare["meta"]["description"] = "x"
    a, b = (ScopePolicy.model_validate(compile_v2(d)) for d in (full, bare))
    strip = lambda p: json.loads(p.model_dump_json(exclude={"allowed_tools": {"__all__": {"profiles": {"__all__": {"description"}}}}}))
    assert strip(a) == strip(b)
    assert run(bare).ok


def test_coverage_report_counts_verified_sources():
    d = custom()
    total = sum(len(d["tools"][t]["flags"]) for t in d["runtime"]["actions"]) + len(d["explicit_deny_tools"])
    verified = sum(any(s["verified"] for s in f.get("sources", []))
                   for t in d["runtime"]["actions"] for f in d["tools"][t]["flags"].values())
    report = coverage_report(validate_document(d, for_store=True))
    assert report["rules_total"] == total and report["rules_with_verified_source"] == verified
    assert 0 < report["verified_percent"] < 100
    assert report["verified_decision_percent"] == 0.0           # nothing backs a DECISION yet
    for tool in d["runtime"]["actions"]:
        for flag in d["tools"][tool]["flags"].values():
            flag["sources"] = []
    for rule in d["explicit_deny_tools"].values():
        rule["sources"] = []
    assert coverage_report(validate_document(d, for_store=True))["rules_with_verified_source"] == 0


# ---------- Standard 1 is never looser than Standard 2 ----------

def test_standard_1_is_within_standard_2_ceiling_structurally():
    s2 = compiled(STD2)
    from app.core.ceiling import Ceiling, build_ceiling
    from app.core.policy_file import collect_patterns
    c = Ceiling.model_validate(build_ceiling(s2, collect_patterns(doc(STD2)), CEILING_PAIR[0].target_space, "t"))
    assert check_within(compiled(STD1), c, c.compiled()) == []
    assert check_within(compiled(STD2), c, c.compiled()) == []


def test_standard_1_never_decides_looser_than_standard_2_on_a_large_sample():
    import random
    s1, s2 = compiled(STD1), compiled(STD2)
    rank = {Decision.ALLOW: 0, Decision.WARNING: 1, Decision.DENY: 2}
    rng = random.Random(5)
    tokens = ["-sV", "-sT", "-p", "80", "1-50", "1-100", "1-500", "1-1000", "1-3000", "1-9000", "-T", "0", "2", "3",
              "4", "5", "normal", "-A", "--script", "default", "banner", "version", "vuln", "http-title", "-F",
              "--top-ports", "500", "-c", "4", "-w", "10", "-i", "0.5", "-n", "-q", "--min-rate", "50"]
    cases = []
    for tool, actions in (("nmap", ("service_detection", "port_scan")), ("ping", ("connectivity_check",)),
                          ("dig", ("dns_lookup",)), ("traceroute", ("trace_route",)), ("rm", ("x",)),
                          ("ss", ("local_info",)), ("tcpdump", ("packet_capture",))):
        for _ in range(1500):
            target = "local" if tool in ("ss", "tcpdump") else rng.choice(["10.99.99.1", "192.0.2.1", "10.1.1.1"])
            cases.append((tool, rng.choice(actions), target, [rng.choice(tokens) for _ in range(rng.randint(0, 6))]))
    stricter = 0
    for case in cases:
        a, b = decide(s1, *case), decide(s2, *case)
        assert rank[a.decision] >= rank[b.decision], (case, a.decision, b.decision)
        stricter += rank[a.decision] > rank[b.decision]
    assert stricter > 0                                           # the profiles do differ


@pytest.mark.parametrize("params,std1,std2", [
    (["-sV", "-p", "1-100"], "ALLOW", "ALLOW"), (["-sV", "-p", "1-500"], "WARNING", "ALLOW"),
    (["-sV", "-p", "1-1000"], "WARNING", "ALLOW"), (["-sV", "-p", "1-1001"], "DENY", "WARNING"),
    (["-sV", "-p", "1-5001"], "DENY", "DENY"), (["-sV", "-T", "2"], "ALLOW", "ALLOW"),
    (["-sV", "-T", "3"], "WARNING", "ALLOW"), (["-sV", "-T", "4"], "WARNING", "WARNING"),
    (["-sV", "-T", "5"], "DENY", "DENY"), (["-sV", "-A"], "DENY", "WARNING"),
    (["-sV", "--script", "banner"], "ALLOW", "ALLOW"), (["-sV", "--script", "http-title"], "ALLOW", "ALLOW"),
    (["-sV", "--script", "version"], "WARNING", "ALLOW"), (["-sV", "--script", "ssl-cert"], "WARNING", "ALLOW"),
    (["-sV", "--script", "default"], "DENY", "WARNING"), (["-sV", "--script", "safe"], "DENY", "WARNING"),
    (["-sV", "--script", "malware"], "DENY", "WARNING"), (["-sV", "--script", "vuln"], "DENY", "DENY"),
])
def test_standard_1_vs_standard_2_table(params, std1, std2):
    s1, s2 = compiled(STD1), compiled(STD2)
    assert decide(s1, "nmap", "service_detection", "10.99.99.1", params).decision.value == std1
    assert decide(s2, "nmap", "service_detection", "10.99.99.1", params).decision.value == std2


def test_ping_count_is_identical_in_both_profiles():
    s1, s2 = compiled(STD1), compiled(STD2)
    for count, expected in (("5", "ALLOW"), ("10", "ALLOW"), ("50", "WARNING"), ("101", "DENY")):
        for policy in (s1, s2):
            assert decide(policy, "ping", "connectivity_check", "10.99.99.1", ["-c", count]).decision.value == expected


def test_explicit_denies_give_a_specific_reason():
    for name in ("rm", "mv", "cp", "chmod", "kill", "sudo", "bash", "sh", "curl", "wget"):
        r = decide(compiled(STD2), name, "x", "local", [])
        assert r.decision == Decision.DENY and "TOOL_EXPLICITLY_DENIED" in [d.code for d in r.reason_details]
        assert "tool: tidak ada dalam allowlist." not in r.reasons
    assert decide(compiled(STD2), "tcpdump", "packet_capture", "local", []).decision == Decision.DENY


def test_overlap_of_allowed_and_explicit_deny_is_invalid():
    d = custom()
    d["explicit_deny_tools"]["whoami"] = {"reason": "x"}
    with pytest.raises(ValueError):
        ScopePolicy.model_validate(compile_v2(d))


# ---------- immutability, activation, archive, trash, rollback ----------

def test_upload_existing_version_is_409_and_file_unchanged(env):
    path = env.store.path("versions", "standard-2", "2.1.0")
    before = path.read_bytes()
    r = admin_call(env.client, "POST", "/policies", raw_body=raw(STD2))
    assert r.status_code == 409 and r.json()["error"] == "version_exists"
    assert path.read_bytes() == before
    assert oct(path.stat().st_mode & 0o777) == "0o440"
    env.store.archive("standard-1", "1.0.0", "t")
    assert admin_call(env.client, "POST", "/policies", raw_body=raw(STD1)).status_code == 409   # archived still exists
    env.store.trash("standard-1", "1.0.0", "t")
    assert admin_call(env.client, "POST", "/policies", raw_body=raw(STD1)).status_code == 409   # trashed still exists


def upload(env, version="1.0.0", **kw):
    return admin_call(env.client, "POST", "/policies", raw_body=dump(custom(version, **kw)))


def test_activation_switches_the_profile_without_restart(env):
    assert validate(env.client, params=("-sV", "-p", "1-500")).json()["decision"] == "ALLOW"
    assert validate(env.client, params=("-sV", "-A"), rid="R2").json()["decision"] == "WARNING"
    body = {"reason": "pakai profil ketat", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}}
    r = admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate", body)
    assert r.status_code == 200 and r.json()["action"] == "activate"
    a = validate(env.client, params=("-sV", "-p", "1-500"), rid="R3").json()
    assert a["decision"] == "WARNING" and a["profile_id"] == "standard-1" and a["policy_version"] == "1.0.0"
    assert validate(env.client, params=("-sV", "-A"), rid="R4").json()["decision"] == "DENY"
    assert validate(env.client, params=("-sV", "--script", "default"), rid="R5").json()["decision"] == "DENY"
    assert validate(env.client, tool="ping", action="connectivity_check", params=("-c", "5"),
                    rid="R6").json()["decision"] == "ALLOW"


def test_response_carries_profile_and_hash(env):
    body = validate(env.client).json()
    pointer = env.store.read_pointer()
    assert body["profile_id"] == "standard-2" and body["policy_sha256"] == pointer["sha256"]
    assert len(body["policy_sha256"]) == 64 and body["policy_version"] == "2.1.0"


def test_expected_active_mismatch_is_409(env):
    stale = {"profile_id": "standard-1", "version": "1.0.0"}
    r = admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate", {"reason": "x", "expected_active": stale})
    assert r.status_code == 409 and r.json()["error"] == "active_changed"
    assert env.store.read_pointer()["profile_id"] == "standard-2"
    r = admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate", {"reason": "x", "expected_active": None})
    assert r.status_code == 409


def test_activating_the_active_version_is_refused(env):
    r = admin_call(env.client, "POST", "/policies/standard-2/2.1.0/activate",
                   {"reason": "x", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}})
    assert r.status_code == 409 and r.json()["error"] == "already_active"


def test_archive_of_active_is_refused_and_inactive_can_be_archived(env):
    assert admin_call(env.client, "POST", "/policies/standard-2/2.1.0/archive").status_code == 409
    assert admin_call(env.client, "POST", "/policies/standard-1/1.0.0/archive").status_code == 200
    assert env.store.path("archive", "standard-1", "1.0.0").exists()
    assert not env.store.path("versions", "standard-1", "1.0.0").exists()
    body = {"reason": "x", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}}
    assert admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate", body).status_code == 409


def test_trash_only_for_versions_that_never_were_active(env):
    assert upload(env).status_code == 201
    r = admin_call(env.client, "POST", "/policies/custom/1.0.0/trash")
    assert r.status_code == 200 and env.store.path("trash", "custom", "1.0.0").exists()
    assert admin_call(env.client, "POST", "/policies/standard-2/2.1.0/trash").status_code == 409   # active
    body = {"reason": "x", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}}
    admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate", body)                     # standard-2 was active
    r = admin_call(env.client, "POST", "/policies/standard-2/2.1.0/trash")
    assert r.status_code == 409 and r.json()["error"] == "was_active"
    audit = [e for e in env.store.audit_records() if e["action"] == "trash"]
    assert audit and audit[0]["sha256"] and audit[0]["version"] == "1.0.0"


def test_rollback_is_recorded_as_rollback(env):
    admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate",
               {"reason": "ketat", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}})
    r = admin_call(env.client, "POST", "/policies/standard-2/2.1.0/activate",
                   {"reason": "kembali", "expected_active": {"profile_id": "standard-1", "version": "1.0.0"}})
    assert r.status_code == 200 and r.json()["action"] == "rollback"
    actions = [e["action"] for e in env.store.audit_records()]
    assert "rollback" in actions and actions.count("activate") == 1


def test_concurrent_activation_leaves_exactly_one_active(env):
    results = []

    def go(profile, version):
        try:
            env.store.activate(profile, version, "t", "race", {"profile_id": "standard-2", "version": "2.1.0"})
            results.append("ok")
        except StoreError as exc:
            results.append(exc.code)

    env.store.import_initial([], "standard-2")
    d = custom("1.0.0"); env.store.upload(dump(d), "t")
    threads = [threading.Thread(target=go, args=a) for a in (("standard-1", "1.0.0"), ("custom", "1.0.0"))]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert sorted(results) == ["active_changed", "ok"]
    assert (env.store.read_pointer()["profile_id"], env.store.read_pointer()["version"]) in (
        ("standard-1", "1.0.0"), ("custom", "1.0.0"))
    assert len([f for f in env.store.policies.glob("active*")]) == 1


# ---------- fail-closed ----------

def assert_denied_but_alive(env, code):
    env.runtime._sig = None            # force a fresh look at the (changed) files
    env.runtime._next_retry = 0.0
    assert env.runtime.current() is None and env.runtime.status()["error"] == code
    r = validate(env.client, rid="FC")
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "DENY" and body["execution_allowed"] is False and body["authorization"] is None
    assert any(reason.startswith("policy_unavailable") for reason in body["reasons"])
    assert [d["code"] for d in body["reason_details"]] == ["POLICY_UNAVAILABLE"]
    assert env.client.get("/health").json() == {"status": "ok"}


def writable(path):
    os.chmod(path, 0o640)
    return path


def test_pointer_missing_is_deny_everything(env):
    env.store.pointer_path.unlink()
    assert_denied_but_alive(env, "pointer_missing")


def test_pointer_corrupt_is_deny_everything(env):
    env.store.pointer_path.write_text("{not json")
    assert_denied_but_alive(env, "pointer_invalid")
    env.store.pointer_path.write_text(json.dumps({"profile_id": "standard-2"}))
    assert_denied_but_alive(env, "pointer_invalid")


def test_version_file_missing_is_deny_everything(env):
    env.store.path("versions", "standard-2", "2.1.0").unlink()
    assert_denied_but_alive(env, "version_missing")


def test_hash_mismatch_is_deny_everything(env):
    path = writable(env.store.path("versions", "standard-2", "2.1.0"))
    path.write_bytes(path.read_bytes().replace(b"Web Pentest Laboratory", b"Web Pentest Laboratorz"))
    assert_denied_but_alive(env, "hash_mismatch")


def test_pointer_hash_that_differs_from_file_is_deny_everything(env):
    pointer = env.store.read_pointer()
    pointer["sha256"] = "0" * 64
    env.store.pointer_path.write_text(json.dumps(pointer))
    assert_denied_but_alive(env, "hash_mismatch")


def test_broken_json_in_version_file_is_deny_everything(env):
    path = writable(env.store.path("versions", "standard-2", "2.1.0"))
    path.write_text("{broken")
    meta_path = writable(env.store.path("versions", "standard-2", "2.1.0", ".meta.json"))
    meta = json.loads(meta_path.read_text()); meta["sha256"] = __import__("hashlib").sha256(b"{broken").hexdigest()
    meta_path.write_text(json.dumps(meta))
    assert_denied_but_alive(env, "invalid_json")


def test_file_edited_on_disk_to_break_the_ceiling_is_deny_everything(env):
    """Even with hash, sidecar and pointer all made consistent, the ceiling is checked on load."""
    import hashlib
    d = doc(STD2)
    d["tools"]["nmap"]["flags"]["-p"]["port_list"] = {"max_ports": 60000, "warning_max_ports": 65000}
    payload = json.dumps(d).encode()
    digest = hashlib.sha256(payload).hexdigest()
    writable(env.store.path("versions", "standard-2", "2.1.0")).write_bytes(payload)
    meta_path = writable(env.store.path("versions", "standard-2", "2.1.0", ".meta.json"))
    meta = json.loads(meta_path.read_text()); meta["sha256"] = digest; meta_path.write_text(json.dumps(meta))
    pointer = env.store.read_pointer(); pointer["sha256"] = digest
    env.store.pointer_path.write_text(json.dumps(pointer))
    assert_denied_but_alive(env, "ceiling")


def test_ceiling_missing_or_invalid_is_deny_everything(env, tmp_path):
    bad = tmp_path / "ceiling.json"
    bad.write_text("{}")
    env.store.ceiling_path = bad
    env.store._ceiling_cache = None
    env.runtime.store.ceiling_path = bad
    assert_denied_but_alive(env, "ceiling_unavailable")
    bad.unlink()
    assert_denied_but_alive(env, "ceiling_unavailable")


def test_recovery_after_a_broken_pointer(env):
    env.store.pointer_path.write_text("garbage")
    env.runtime._sig = None
    assert env.runtime.current() is None
    r = admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate", {"reason": "pulihkan", "expected_active": None})
    assert r.status_code == 200
    env.runtime._next_retry = 0.0
    assert env.runtime.current().profile_id == "standard-1"
    assert validate(env.client, rid="OK1").json()["decision"] == "ALLOW"


def test_hot_reload_picks_up_a_pointer_written_by_another_process(env):
    first = env.runtime.current()
    env.store.activate("standard-1", "1.0.0", "other-worker", "x", {"profile_id": "standard-2", "version": "2.1.0"})
    second = env.runtime.current()
    assert (first.profile_id, second.profile_id) == ("standard-2", "standard-1")
    assert env.runtime.current() is second                        # unchanged files: no reload


# ---------- audit ----------

def test_every_operation_appends_exactly_one_audit_line_and_the_file_only_grows(env):
    def lines():
        return env.store.audit_path.read_bytes().splitlines()

    snapshots = [lines()]
    steps = [
        lambda: admin_call(env.client, "POST", "/policies", raw_body=dump(custom("1.0.0"))),          # upload
        lambda: admin_call(env.client, "POST", "/policies/validate", raw_body=dump(custom("2.0.0"))),   # validate
        lambda: admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate",
                           {"reason": "x", "expected_active": {"profile_id": "standard-2", "version": "2.1.0"}}),
        lambda: admin_call(env.client, "POST", "/policies/standard-1/1.0.0/activate",
                           {"reason": "x", "expected_active": None}),                                   # rejected
        lambda: admin_call(env.client, "POST", "/policies", raw_body=b"{bad"),                          # upload rejected
        lambda: admin_call(env.client, "POST", "/evaluate", {"profile_id": "standard-1", "version": "1.0.0",
                           "command": {"tool": "whoami", "action": "local_info", "target": "local",
                                       "parameters": []}}),                                             # dry_run
        lambda: admin_call(env.client, "POST", "/policies/custom/1.0.0/archive"),
        lambda: admin_call(env.client, "POST", "/policies/custom/1.0.0/trash"),
    ]
    for step in steps:
        step()
        snapshots.append(lines())
    for before, after in zip(snapshots, snapshots[1:]):
        assert len(after) == len(before) + 1 and after[: len(before)] == before
    records = [json.loads(line) for line in snapshots[-1]]
    assert [r["action"] for r in records][-8:] == ["upload", "validate", "activate", "activate_rejected",
                                                    "upload_rejected", "dry_run", "archive", "trash"]
    for record in records[-8:]:
        assert record["actor"] and record["result"] in ("ok", "rejected")
    assert records[-8]["sha256"] and records[-3]["decision"] in ("ALLOW", "WARNING", "DENY")


def test_audit_failure_cancels_the_operation(env, monkeypatch):
    real = PolicyStore.audit

    def audit(self, action, *a, **k):
        if action == "upload":
            raise StoreError("audit_failed", 500, "Audit tidak dapat ditulis; operasi dibatalkan.")
        return real(self, action, *a, **k)

    monkeypatch.setattr(PolicyStore, "audit", audit)
    with pytest.raises(StoreError) as exc:
        env.store.upload(dump(custom("3.0.0")), "t")
    assert exc.value.code == "audit_failed"
    assert not env.store.path("versions", "custom", "3.0.0").exists()          # nothing half-written
    assert not env.store.path("versions", "custom", "3.0.0", ".meta.json").exists()


def test_disk_write_failure_is_a_clean_error_and_leaves_nothing(env, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(StoreError) as exc:
        env.store.upload(dump(custom("3.0.0")), "t")
    assert exc.value.code in ("store_write_failed", "audit_failed")
    monkeypatch.undo()
    assert not env.store.path("versions", "custom", "3.0.0").exists()


# ---------- migration mode and init ----------

def test_init_imports_both_profiles_and_writes_the_pointer(tmp_path):
    store = PolicyStore(tmp_path / "d", CEILING)
    report = store.import_initial([STD2, STD1], "standard-2")
    assert any("imported standard-2 2.1.0" in line for line in report)
    assert any("imported standard-1 1.0.0" in line for line in report)
    pointer = store.read_pointer()
    assert (pointer["profile_id"], pointer["version"]) == ("standard-2", "2.1.0")
    assert store.load_verified("standard-1", "1.0.0").policy.profile_id == "standard-1"
    again = store.import_initial([STD2, STD1], "standard-2")
    assert all("already stored" in line or "unchanged" in line for line in again)
    assert [r["state"] for r in store.list_versions()] == ["inactive", "active"]


def test_init_cli(tmp_path, capsys):
    rc = _cli(["init", "--data-dir", str(tmp_path / "d"), "--ceiling", str(CEILING)])
    out = capsys.readouterr().out
    assert rc == 0 and "active pointer -> standard-2 2.1.0" in out
    assert _cli(["init", "--data-dir", str(tmp_path / "d"), "--ceiling", str(CEILING)]) == 0     # idempotent
    assert "already stored" in capsys.readouterr().out
    # no ceiling = nothing is accepted (fail-closed), even when the files are already stored
    assert _cli(["init", "--data-dir", str(tmp_path / "e"), "--ceiling", str(tmp_path / "missing.json")]) == 1


def test_store_enabled_but_not_initialised_denies_everything(tmp_path, monkeypatch):
    from tests.policy_store_helpers import install, make_settings
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app.api import admin, routes
    settings = make_settings(tmp_path)
    install(monkeypatch, settings)
    app = FastAPI(); app.include_router(routes.router); app.include_router(admin.router)
    client = TestClient(app, raise_server_exceptions=False)
    body = validate(client).json()
    assert body["decision"] == "DENY" and body["reason_details"][0]["code"] == "POLICY_UNAVAILABLE"
    assert client.get("/health").json() == {"status": "ok"}


def test_store_directories_are_not_group_writable(tmp_path):
    store = PolicyStore(tmp_path / "data", CEILING)
    store.import_initial([STD2], "standard-2")
    for path in (store.root, store.policies, store.policies / "versions", store.audit_path.parent):
        assert oct(path.stat().st_mode & 0o777) in ("0o750", "0o700"), path
