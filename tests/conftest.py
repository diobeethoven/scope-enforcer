"""
Fixture kebijakan untuk tes.

Tes tidak boleh bergantung pada policy produksi (target engagement nyata
diisi administrator). Kita kompilasi kebijakan v2 yang sebenarnya (tool,
flag, aturan ATT&CK) dan HANYA mengganti allowed_targets dengan target lab
tes. Hasilnya (bentuk internal) ditulis ke file sementara dan dipakai lewat
SCOPE_RULES_PATH sebelum modul aplikasi memuat settings.
"""

import json
import os
import tempfile
from pathlib import Path

from app.core.policy_v2 import compile_v2

# Engine tests run on a frozen copy of the full research policy (2.0.0) so that
# hardening the production policy does not silently change engine test data.
V2_FILE = Path(__file__).resolve().parent / "fixtures" / "scope_rules.v2.full.json"
# The deployed policy; pinned by tests/test_production_policy.py.
PROD_FILE = Path(__file__).resolve().parent.parent / "policy_v2" / "scope_rules.v2.json"

TEST_TARGETS = [
    {"type": "ip", "value": "192.168.100.50"},
]

_data = compile_v2(json.loads(V2_FILE.read_text(encoding="utf-8")))
_data["allowed_targets"] = TEST_TARGETS
_tmp = Path(tempfile.mkdtemp(prefix="scope-enforcer-tests-")) / "scope_rules.test.json"
_tmp.write_text(json.dumps(_data), encoding="utf-8")
os.environ["SCOPE_RULES_PATH"] = str(_tmp)
