"""
Compiler kebijakan v2 (scope_rules.v2.json) -> bentuk internal ScopePolicy.

v2 adalah hasil riset (ATT&CK, flag per tool). Compiler mengubahnya menjadi
dict yang divalidasi oleh ScopePolicy, sehingga semua invarian keamanan
(default DENY, risk HIGH = DENY, dst.) tetap diperiksa di satu tempat.

Aturan penggabungan keputusan (decision_precedence: deny > warning > allow):
- kategori flag pada file v2,
- cakupan ATT&CK teknik flag (attack_scope_policy): semua taktik di luar
  scope -> deny; sebagian di luar -> warning,
- force_deny (runtime): flag yang membawa target/rentang tambahan atau
  membaca target dari file; nilainya tidak dapat dicocokkan dengan scope,
- tool dengan arity yang belum terverifikasi dibatasi maksimal
  unverified_arity_max_decision (tidak pernah ALLOW otomatis).

Fail-closed: data yang tidak konsisten melempar ValueError (-> PolicyError).
"""

from typing import Any

_RANK = {"allow": 0, "warning": 1, "deny": 2}
_RISK = {"allow": "LOW", "warning": "MEDIUM", "deny": "HIGH"}


def _strictest(*categories: str) -> str:
    for category in categories:
        if category not in _RANK:
            raise ValueError(f"kategori tidak dikenal: {category!r}.")
    return max(categories, key=lambda c: _RANK[c])


def _technique_category(techniques: list[str], catalog: dict, allowed_tactics: set[str], policy: dict) -> str:
    result = "allow"
    for tid in techniques:
        entry = catalog.get(tid)
        if entry is None:
            raise ValueError(f"teknik {tid} tidak ada di technique_catalog.")
        tactics = set(entry["tactics"])
        if not tactics:
            raise ValueError(f"teknik {tid} tidak punya taktik.")
        outside = tactics - allowed_tactics
        if not outside:
            category = "allow"
        elif outside == tactics:
            category = policy["technique_all_tactics_outside"]
        else:
            category = policy["technique_some_tactics_outside"]
        result = _strictest(result, category)
    return result


def _compile_option(
    tool: str, flag: str, rule: dict, *, catalog, allowed_tactics, scope_policy,
    verified: bool, cap: str, forced_deny: bool, unknown_value: str = "deny",
) -> dict[str, Any]:
    arity = rule["arity"]
    technique = _technique_category(rule.get("techniques", []), catalog, allowed_tactics, scope_policy)
    has_value_rules = "values" in rule or "numeric" in rule
    if "pattern" in rule and ("values" in rule or "numeric" in rule or "port_list" in rule):
        raise ValueError(f"{tool} {flag}: pattern tidak boleh digabung dengan values/numeric/port_list.")
    # Jika flag punya aturan per-nilai (values/numeric), nilai yang menentukan;
    # kategori flag hanya berlaku untuk flag tanpa aturan nilai.
    category = _strictest(technique if has_value_rules else rule["category"], technique)
    if not verified:
        category = _strictest(category, cap)
    if forced_deny:
        category = "deny"

    if arity == "deny":
        return {"arity": 0, "decision": "DENY", "risk": "HIGH",
                "reason": "bentuk flag tidak dapat dinyatakan dengan aman pada kebijakan."}

    out: dict[str, Any] = {
        "decision": category.upper(),
        "risk": _RISK[category],
        "reason": rule["reason"],
    }
    if category == "deny":
        out["arity"] = 0
        if forced_deny:
            out["reason"] = "nilai flag tidak dapat divalidasi terhadap allowed_targets; dilarang."
        return out

    if arity == "target":
        out.update(arity=0, takes_target=True)
        return out
    if arity == 0:
        if has_value_rules or "pattern" in rule:
            raise ValueError(f"{tool} {flag}: values/numeric pada flag arity 0.")
        out["arity"] = 0
        return out
    if arity != 1:
        raise ValueError(f"{tool} {flag}: arity tidak valid.")

    out["arity"] = 1
    if "port_list" in rule:
        out.update(value_type="port_list", **rule["port_list"])
    elif "pattern" in rule:
        # Value restricted by a regex (e.g. an interface name); the flag's own category
        # applies when it matches, anything else is DENY.
        out.update(value_type="pattern", pattern=rule["pattern"])
    elif "numeric" in rule:
        numeric = rule["numeric"]
        direction = numeric.get("direction", "max")
        if direction == "min":
            out.update(value_type="number_min", allow_min=str(numeric["allow_min"]),
                       warning_min=str(numeric["warning_min"]))
        elif direction == "max":
            out.update(value_type="int_range", allow_max=numeric["allow_max"],
                       warning_max=numeric["warning_max"])
        else:
            raise ValueError(f"{tool} {flag}: numeric.direction tidak valid.")
    elif "values" in rule:
        allowed: list[str] = []
        warned: list[str] = []
        for value, value_category in rule["values"].items():
            effective = _strictest(value_category, category)
            if effective == "allow":
                allowed.append(value)
            elif effective == "warning":
                warned.append(value)
        if not (allowed or warned):
            out["arity"] = 0
            out["decision"], out["risk"] = "DENY", "HIGH"
            return out
        out.update(value_type="enum", allowed_values=allowed, warning_values=warned)
    else:
        # Nilai bebas tanpa aturan (values/numeric/port_list): nilainya "tidak dikenal".
        # Keputusannya mengikuti defaults.unknown_value (deny atau warning), tidak
        # pernah ALLOW otomatis.
        # Administrator opt-in per flag (`free_text: true`): the flag's own category
        # applies instead of unknown_value (still capped for unverified tools above).
        if rule.get("free_text") is True:
            effective = category
        elif "free_text" in rule:
            raise ValueError(f"{tool} {flag}: free_text harus true bila ada.")
        else:
            effective = _strictest(category, unknown_value)
        if effective == "deny":
            return {"arity": 0, "decision": "DENY", "risk": "HIGH",
                    "reason": "nilai bebas tidak dapat divalidasi terhadap kebijakan; dilarang."}
        out.update(decision=effective.upper(), risk=_RISK[effective], value_type="text")
    return out


def _compile_positional(tool_name: str, spec: dict, verified: bool, cap: str) -> dict | None:
    rule = spec.get("positional")
    if rule is None:
        if spec.get("max_positional", 0):
            raise ValueError(f"{tool_name}: max_positional tanpa aturan positional.")
        return None
    if _strictest(rule.get("category", "allow"), "allow") == "deny":
        raise ValueError(f"{tool_name}: aturan positional tidak boleh deny; hapus aturan agar ditolak.")
    category = _strictest(rule.get("category", "allow"), cap if not verified else "allow")
    if category == "deny":
        return None  # unverified tool: no positional is accepted (everything stays DENY)
    return {"pattern": rule["pattern"], "decision": category.upper(), "risk": _RISK[category],
            "reason": rule.get("reason"), "deny_values": rule.get("deny_values", [])}


def _compile_companion(rule: dict, verified: bool, cap: str) -> dict:
    category = _strictest(rule["category"], cap if not verified else "allow")
    return {"option": rule["option"], "any_of": rule["any_of"], "decision": category.upper(),
            "risk": _RISK[category], "reason": rule.get("reason")}


def _compile_objects(tool_name: str, tool: dict, *, catalog, allowed_tactics, scope_policy,
                     verified: bool, cap: str) -> tuple[dict, dict, dict]:
    """Generic object-verb table -> (objects, object_aliases, object_args)."""
    spec = tool.get("objects")
    if not isinstance(spec, dict) or not spec:
        raise ValueError(f"{tool_name}: konstruk objects tanpa tabel yang valid.")
    objects: dict[str, Any] = {}
    aliases: dict[str, str] = {}
    for name, obj in spec.items():
        verbs_in = obj.get("verbs")
        if not isinstance(verbs_in, dict) or not verbs_in:
            raise ValueError(f"{tool_name} {name}: tabel verb kosong atau tidak valid.")
        technique = _technique_category(obj.get("techniques", []), catalog, allowed_tactics, scope_policy)
        verbs: dict[str, Any] = {}
        for verb, rule in verbs_in.items():
            category = _strictest(rule["category"], technique)
            if not verified:
                category = _strictest(category, cap)
            verbs[verb] = {"decision": category.upper(), "risk": _RISK[category], "reason": rule["reason"]}
        default = obj.get("default_verb")
        if default is None:
            default = "show" if "show" in verbs else "list" if "list" in verbs else None
        objects[name] = {"verbs": verbs, "default_verb": default}
        for alias in obj.get("aliases", []):
            if alias in aliases and aliases[alias] != name:
                raise ValueError(f"{tool_name}: alias '{alias}' ambigu.")
            if alias in spec and alias != name:
                raise ValueError(f"{tool_name}: alias '{alias}' bentrok dengan objek lain.")
            if alias != name:
                aliases[alias] = name
    args_in = tool.get("object_args", {})
    allowed = tool.get("object_args_allowed")
    if allowed is not None and set(allowed) != set(args_in):
        raise ValueError(f"{tool_name}: object_args_allowed harus sama dengan kunci object_args.")
    args = {name: {"arity": rule["arity"], **({"pattern": rule["pattern"]} if "pattern" in rule else {})}
            for name, rule in args_in.items()}
    return objects, aliases, args


def compile_v2(data: dict) -> dict[str, Any]:
    meta, runtime = data["meta"], data["runtime"]
    scope_policy = data["attack_scope_policy"]
    catalog = data["technique_catalog"]
    allowed_tactics = set(scope_policy["allowed_tactics"])
    cap = runtime["unverified_arity_max_decision"]
    force_deny = runtime.get("force_deny", {})
    defaults = data["defaults"]

    if meta.get("decision_precedence") != ["deny", "warning", "allow"]:
        raise ValueError("decision_precedence harus deny > warning > allow.")
    if defaults.get("unknown_tool") != "deny" or defaults.get("unknown_flag") != "deny":
        raise ValueError("unknown_tool dan unknown_flag harus 'deny'.")
    unknown_value = defaults.get("unknown_value")
    if unknown_value not in ("warning", "deny"):
        raise ValueError("unknown_value harus 'warning' atau 'deny'.")

    # Konsistensi catalog: scope_status harus sesuai taktik.
    for tid, entry in catalog.items():
        outside = set(entry["tactics"]) - allowed_tactics
        expected = ("in_scope" if not outside
                    else "out_of_scope" if outside == set(entry["tactics"]) else "mixed")
        if entry["scope_status"] != expected:
            raise ValueError(f"{tid}: scope_status tidak sesuai taktik.")

    tools: dict[str, Any] = {}
    for tool_name, actions in runtime["actions"].items():
        tool = data["tools"].get(tool_name)
        if tool is None:
            raise ValueError(f"action untuk tool '{tool_name}' yang tidak ada di tools.")
        verified = bool(tool["arity_verified"])
        always_deny = tool.get("always_deny", False)
        if always_deny not in (True, False):
            raise ValueError(f"{tool_name}: always_deny harus boolean.")
        if "subcommands" in tool and not tool["subcommands"]:
            raise ValueError(f"{tool_name}: konstruk subcommands tanpa tabel yang valid.")
        objects, object_aliases, object_args = (
            _compile_objects(tool_name, tool, catalog=catalog, allowed_tactics=allowed_tactics,
                             scope_policy=scope_policy, verified=verified, cap=cap)
            if "objects" in tool else ({}, {}, {})
        )
        # Metadata saja (versi tool yang diuji di VM 1); tidak mengubah keputusan.
        tested = tool.get("tested_version")
        if tested is not None and not (isinstance(tested, str) and tested.strip()):
            raise ValueError(f"{tool_name}: tested_version harus string tidak kosong.")
        options = {
            flag: _compile_option(
                tool_name, flag, rule, catalog=catalog, allowed_tactics=allowed_tactics,
                scope_policy=scope_policy, verified=verified, cap=cap,
                forced_deny=flag in force_deny.get(tool_name, ()),
                unknown_value=unknown_value,
            )
            for flag, rule in tool.get("flags", {}).items()
            if flag.startswith(("-", "+"))  # selain itu bukan flag CLI -> tidak dikenal -> DENY
        }
        subcommands: dict[str, Any] = {}
        for name, rule in tool.get("subcommands", {}).items():
            category = _strictest(
                rule["category"],
                _technique_category(rule.get("techniques", []), catalog, allowed_tactics, scope_policy),
            )
            if not verified:
                category = _strictest(category, cap)
            subcommands[name] = {"decision": category.upper(), "risk": _RISK[category],
                                 "reason": rule["reason"]}

        profiles: dict[str, Any] = {}
        action_rules: dict[str, Any] = {}
        for action, spec in actions.items():
            positional = _compile_positional(tool_name, spec, verified, cap)
            profiles[action] = {
                "description": f"{tool_name}: {action} (kebijakan v{meta['policy_version']}, ATT&CK {meta['attack_version']}).",
                "required_options": spec.get("required_options", []),
                "allow_positional_arguments": False,
                "max_duration_seconds": spec["max_duration_seconds"],
                "options": options,
                "subcommands": subcommands,
                "arity_verified": verified,
                "max_positional": spec.get("max_positional", 0) if positional else 0,
                "required_any_of": spec.get("required_any_of", []),
                "companion_rules": [_compile_companion(c, verified, cap) for c in spec.get("companion_rules", [])],
                "bundled_flags": spec.get("bundled_flags", False),
                "objects": objects,
                "object_aliases": object_aliases,
                "object_args": object_args,
                **({"positional": positional} if positional else {}),
            }
            action_rules[action] = {
                "profile": action,
                "target_types": spec["target_types"],
                "base_risk": spec["base_risk"],
            }
        entry: dict[str, Any] = {"actions": action_rules, "profiles": profiles}
        if always_deny:
            # Denied whatever the flags/target/action; the policy reason is kept for audit.
            entry["always_deny"] = True
            entry["always_deny_reason"] = tool["default"]["reason"]
            _technique_category(tool["default"].get("techniques", []), catalog, allowed_tactics, scope_policy)
        tools[tool_name] = entry

    explicit = {
        name: {"reason": rule["reason"]}
        for name, rule in data.get("explicit_deny_tools", {}).items()
    }
    return {
        "policy_version": meta["policy_version"],
        **({"profile_id": meta["profile_id"]} if meta.get("profile_id") else {}),
        **({"explicit_deny_tools": explicit} if explicit else {}),
        "scope_name": data["engagement"]["scope_name"],
        "default_policy": runtime["default_policy"],
        "global_rules": runtime["global_rules"],
        "allowed_targets": data["engagement"]["allowed_targets"],
        **{k: data["engagement"][k] for k in ("valid_from", "valid_until") if data["engagement"].get(k)},
        "allowed_tools": tools,
        "risk_policy": runtime["risk_policy"],
    }
