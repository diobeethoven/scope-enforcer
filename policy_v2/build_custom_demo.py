"""Builds a Custom demo profile (Standard 2, tightened: fewer ports, nmap -T max 2). Not installed anywhere."""
import copy, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app.core.ceiling import check_within, load_ceiling  # noqa: E402
from app.core.policy import ScopePolicy  # noqa: E402
from app.core.policy_file import validate_document  # noqa: E402
from app.core.policy_v2 import compile_v2  # noqa: E402

H = ROOT / "policy_v2"
d = copy.deepcopy(json.loads((H / "profiles/standard-2.json").read_text(encoding="utf-8")))
d["meta"].update({"profile_id": "custom-demo", "policy_version": "1.0.0", "parent_version": "standard-2:2.1.0",
                  "description": "Demo Custom: Standar 2 diperketat (port maksimal 100, nmap -T maksimal 2)."})
f = d["tools"]["nmap"]["flags"]
f["-p"]["port_list"] = {"max_ports": 50, "warning_max_ports": 100}
f["-T"]["values"] = {"0": "allow", "1": "allow", "2": "allow", "3": "warning", "4": "deny", "5": "deny",
                     "paranoid": "allow", "sneaky": "allow", "polite": "allow", "normal": "warning",
                     "aggressive": "deny", "insane": "deny"}
validate_document(d, for_store=True)
c, cp = load_ceiling(H / "ceiling.json")
v = check_within(ScopePolicy.model_validate(compile_v2(d)), c, cp)
print("within ceiling:", not v, [x.code for x in v][:5])
(H / "profiles/custom-demo.json").write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
