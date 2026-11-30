"""Store disabled = the old single-file behaviour; shipped profile files are reproducible."""

import importlib.util
import json

import pytest

from app.core.policy_file import json_schema
from app.core.policy_runtime import legacy_sha256
from app.core.policy_store import PolicyStore, StoreError
from tests.policy_store_helpers import CEILING, PROFILES, ROOT
from tests.test_api import BASE, client, log_path, post  # noqa: F401


def test_store_disabled_behaves_as_before_and_is_stamped_legacy(client):
    body = post(client, BASE).json()
    assert body["decision"] == "ALLOW" and body["policy_version"]
    assert body["profile_id"] == "legacy" and body["policy_sha256"] == legacy_sha256()
    assert set(body["authorization"]) == {"issued_at", "expires_at", "algorithm", "signature"}   # v1 shape
    assert client.get("/health").json() == {"status": "ok"}


def test_store_disabled_has_no_policy_unavailable_path(client):
    body = post(client, {**BASE, "tool": "rm"}).json()
    assert body["decision"] == "DENY"
    assert not any(r.startswith("policy_unavailable") for r in body["reasons"])


def test_history_record_carries_profile_and_hash(client, log_path):
    post(client, BASE)
    record = json.loads(log_path.read_text().splitlines()[-1])
    assert record["profile_id"] == "legacy" and record["policy_sha256"] == legacy_sha256()


def _load_builder():
    spec = importlib.util.spec_from_file_location("build_profiles", ROOT / "policy_v2" / "build_profiles.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_shipped_profile_files_are_up_to_date_with_their_builder():
    builder = _load_builder()
    std2 = builder.standard_2()
    std1 = builder.standard_1(std2)
    assert json.loads((PROFILES / "standard-2.json").read_text()) == std2
    assert json.loads((PROFILES / "standard-1.json").read_text()) == std1


def test_schema_file_is_up_to_date():
    assert json.loads((ROOT / "policy_v2" / "policy.schema.json").read_text()) == json.loads(json.dumps(json_schema()))


def test_ceiling_file_is_derived_from_standard_2_and_lists_the_forbidden_tools():
    ceiling = json.loads(CEILING.read_text())
    assert set(ceiling["forbidden_tools"]) == {"rm", "mv", "cp", "chmod", "kill", "sudo", "bash", "sh", "curl",
                                               "wget", "tcpdump"}
    assert ceiling["target_space"] == [{"type": "ip", "value": "192.0.2.1"}, {"type": "ip", "value": "10.99.99.1"}]
    assert ceiling["policy"]["default_policy"] == "DENY"
    assert ceiling["policy"]["profile_id"] == "standard-2"


@pytest.mark.parametrize("profile,version", [("../x", "1.0.0"), ("custom", "../../etc"), ("Custom", "1.0.0"),
                                              ("custom", "1.0"), ("", "1.0.0"), ("a/b", "1.0.0"), (None, "1.0.0")])
def test_ids_cannot_escape_the_store(tmp_path, profile, version):
    store = PolicyStore(tmp_path, CEILING)
    with pytest.raises(StoreError) as exc:
        store.path("versions", profile, version)
    assert exc.value.status == 400


def test_old_config_without_the_new_settings_means_store_off_and_v1(monkeypatch):
    """The code can be installed before config.py gets the new settings (runbook step 1)."""
    from types import SimpleNamespace
    from app.api import routes
    old = SimpleNamespace()                                   # no policy_store_enabled, no auth_version_issue
    monkeypatch.setattr(routes, "get_settings", lambda: old)
    assert routes._store_enabled() is False and routes._auth_version_issue() == 1
