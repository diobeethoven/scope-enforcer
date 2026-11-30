"""
policy_v2/local_target_vectors.json (built by policy_v2/build_local_vectors.py) must stay in sync with the
engine and with app/core/signing.py. Dummy secret only; candidate policy 2.1.0 is loaded from file and never
installed.
"""

import json
from pathlib import Path

import pytest

from app.core import signing
from app.core.policy import load_policy
from app.services.decision_engine import evaluate

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "policy_v2" / "local_target_vectors.json").read_text(encoding="utf-8"))
CASES = VECTORS["cases"]


@pytest.fixture(scope="module")
def policy():
    return load_policy(ROOT / "policy_v2" / "scope_rules.v2.1.0.candidate.json")


def test_vector_file_has_cases_for_allow_and_deny():
    decisions = {c["expected"]["decision"] for c in CASES}
    assert decisions == {"ALLOW", "DENY"}
    assert len(CASES) >= 20
    assert VECTORS["dummy_signing_secret"].startswith("vector-dummy-")


@pytest.mark.parametrize("case", CASES, ids=[c["label"] for c in CASES])
def test_engine_decision_matches_vector(policy, case):
    resp = evaluate(dict(case["request"]), policy).response
    exp = case["expected"]
    assert resp.decision.value == exp["decision"]
    assert resp.risk_level.value == exp["risk_level"]
    assert resp.execution_allowed is exp["execution_allowed"]
    assert [d.code for d in resp.reason_details] == exp["reason_codes"]


@pytest.mark.parametrize("case", [c for c in CASES if "authorization" in c], ids=lambda c: c["label"])
def test_signature_matches_vector(case):
    req, auth = case["request"], case["authorization"]
    secret = VECTORS["dummy_signing_secret"]
    args = (req["request_id"], req["tool"], req["action"], req["target"], req["parameters"], VECTORS["policy_version"])

    v1 = signing.canonical_string(*args, auth["issued_at"], auth["expires_at"])
    assert v1 == auth["v1"]["canonical"]
    assert signing._sign(v1, secret) == auth["v1"]["signature"]

    v2 = signing.canonical_string_v2(*args, auth["v2"]["profile_id"], auth["v2"]["policy_sha256"],
                                     auth["issued_at"], auth["expires_at"])
    assert v2 == auth["v2"]["canonical"]
    assert signing._sign(v2, secret) == auth["v2"]["signature"]


def test_local_is_signed_as_an_ordinary_target_string():
    case = next(c for c in CASES if c["label"] == "local_info no parameters")
    assert "5:local" in case["authorization"]["v1"]["canonical"]
    assert "5:local" in case["authorization"]["v2"]["canonical"]


def test_only_allow_vectors_carry_an_authorization():
    for case in CASES:
        assert ("authorization" in case) == (case["expected"]["decision"] == "ALLOW")
