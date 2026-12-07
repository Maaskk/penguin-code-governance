"""SARIF 2.1.0 result levels, for the originating scanner's policy."""
LEVELS = {"error", "warning", "note", "none"}


def indexed(items, ref, keys):
    """Resolve a component or rule reference, rejecting conflicting identifiers."""
    index = ref.get("index", -1)
    if type(index) is not int or index < -1:
        raise TypeError("Invalid SARIF index")
    candidates = [items[index]] if index >= 0 else items
    for key in keys:
        if key in ref:
            candidates = [item for item in candidates if item.get(key) == ref[key]]
    if len(candidates) != 1:
        raise TypeError("Ambiguous SARIF reference")
    return candidates[0]


def descriptor(tool, ref):
    component = tool.get("driver", {})
    if ref.get("toolComponent"):
        component = indexed(tool.get("extensions", []), ref["toolComponent"], ("name","guid"))
    rules = component.get("rules", [])
    name = ref.get("id")
    if ref.get("index", -1) != -1 or "guid" in ref:
        rule = indexed(rules, ref, ("guid",))
        if name is not None and name != rule["id"] and name.rpartition("/")[0] != rule["id"]:
            raise TypeError("Inconsistent rule ID")
    else:
        if not isinstance(name, str):
            raise TypeError("Missing rule ID")
        matches = [item for item in rules if item["id"] == name]
        if not matches and "/" in name:
            matches = [item for item in rules if item["id"] == name.rpartition("/")[0]]
        if len(matches) > 1:
            raise TypeError("Ambiguous rule ID")
        rule = matches[0] if matches else {"id": name}
    return component, rule


def resolve(run, result):
    ref = dict(result.get("rule", {}))
    for field, key in (("ruleId","id"), ("ruleIndex","index")):
        if field in result:
            if key in ref and ref[key] != result[field]:
                raise TypeError("Conflicting rule references")
            ref[key] = result[field]
    tool = run.get("tool", {})
    component, rule = descriptor(tool, ref)
    rule_id = ref.get("id", rule["id"])
    kind = result.get("kind", "fail")
    if kind not in {"fail","pass","open","notApplicable","review","informational"}:
        raise TypeError("Invalid result kind")
    raw = result.get("level")
    if "level" in result:
        level, source = raw, "result"
    elif kind != "fail":
        level, source = "none", "result_kind"
    else:
        config = rule.get("defaultConfiguration", {})
        level, source = (config["level"], "rule_default") if "level" in config else ("warning", "sarif_default")
        invocations = run.get("invocations", [])
        index = result.get("provenance", {}).get("invocationIndex", 0 if len(invocations)==1 else -1)
        if type(index) is not int or index < -1:
            raise TypeError("Invalid invocation index")
        if index >= 0:
            overrides = invocations[index].get("ruleConfigurationOverrides", [])
            matched = False
            for override in overrides:
                target, desc = descriptor(tool, override["descriptor"])
                if target is component and desc["id"] == rule["id"]:
                    if matched:
                        raise TypeError("Duplicate rule override")
                    matched = True
                    if "level" in override["configuration"]:
                        level, source = override["configuration"]["level"], "invocation_override"
    if level not in LEVELS or (kind != "fail" and level != "none"):
        raise TypeError("Invalid level for result kind")
    return rule_id, dict(raw_severity=raw, severity=level, severity_source=source, result_kind=kind)
