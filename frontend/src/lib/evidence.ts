export type Observation = {
  tool: string;
  rule: string;
  level: string;
  levelSource: string;
  path: string;
  line: number;
  message: string;
};
export type Group = {
  path: string;
  line: number;
  items: Observation[];
  disagreement: boolean;
};

function label(value: unknown, limit = 300) {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > limit ||
    /[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/u.test(value)
  )
    throw Error(
      "Use a SARIF report with valid tool names, rule IDs and file paths.",
    );
  return value;
}

export function readEvidence(raw: string) {
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    throw Error("Choose a valid JSON file.");
  }
  if (
    data?.version !== "2.1.0" ||
    !Array.isArray(data.runs) ||
    !data.runs.length ||
    data.runs.length > 32
  )
    throw Error("Choose SARIF 2.1.0 with 1–32 runs.");
  const items: Observation[] = [];
  const tools: string[] = [];
  let unlocated = 0,
    partial = false;
  for (const run of data.runs) {
    const tool = label(run?.tool?.driver?.name, 100);
    tools.push(tool);
    if (!Array.isArray(run.results) || run.results.length > 5000)
      throw Error("Each run needs a results array with at most 5,000 entries.");
    if (
      run.invocations?.some(
        (i: { executionSuccessful?: boolean }) =>
          i?.executionSuccessful === false,
      )
    )
      partial = true;
    const defaults = new Map<string, string>();
    const rules = run.tool.driver.rules ?? [];
    for (const rule of rules) {
      defaults.set(
        rule.id,
        defaults.has(rule.id)
          ? "unspecified"
          : (rule.defaultConfiguration?.level ?? "warning"),
      );
    }
    const overrides = run.invocations?.some(
      (invocation: { ruleConfigurationOverrides?: unknown[] }) =>
        invocation.ruleConfigurationOverrides?.length,
    );
    for (const result of run.results) {
      const location = result?.locations?.[0]?.physicalLocation;
      const line = location?.region?.startLine;
      if (
        !location?.artifactLocation?.uri ||
        !Number.isSafeInteger(line) ||
        line < 1
      ) {
        unlocated++;
        continue;
      }
      const path = label(location.artifactLocation.uri, 1024);
      const index = result.ruleIndex ?? result.rule?.index ?? -1;
      const ruleId = result.ruleId ?? result.rule?.id ?? rules[index]?.id;
      const rule = label(ruleId ?? "Unspecified");
      const simpleRule =
        ruleId &&
        !overrides &&
        !result.rule?.toolComponent &&
        (index === -1 || rules[index]?.id === ruleId) &&
        (!result.rule?.id || result.rule.id === ruleId);
      let level = result.level;
      let levelSource = "result";
      if (
        level === undefined &&
        simpleRule &&
        (result.kind ?? "fail") === "fail"
      ) {
        level = defaults.get(rule) ?? "warning";
        levelSource = "default";
      }
      if (!["error", "warning", "note", "none"].includes(level)) {
        level = "unspecified";
        levelSource = "unresolved";
      }
      items.push({
        tool,
        path,
        line,
        level,
        levelSource,
        rule,
        message:
          typeof result.message?.text === "string"
            ? result.message.text.slice(0, 500)
            : "",
      });
      if (items.length > 5000)
        throw Error("Use a smaller report with at most 5,000 located results.");
    }
  }
  return { items, tools, unlocated, partial };
}

export function groupEvidence(items: Observation[]): Group[] {
  const groups = new Map<string, Group>();
  for (const item of items) {
    const { line } = item;
    const path = item.path.replace(/^file:\/\/\/(?=[^/])/, "/");
    const id = JSON.stringify([path, line]);
    const group = groups.get(id) ?? {
      path,
      line,
      items: [],
      disagreement: false,
    };
    group.items.push(item);
    groups.set(id, group);
  }
  for (const group of groups.values()) {
    const explicit = group.items.filter((i) => i.level !== "unspecified");
    group.disagreement =
      new Set(explicit.map((i) => i.level)).size > 1 &&
      new Set(explicit.map((i) => i.tool)).size > 1;
  }
  return [...groups.values()].sort(
    (a, b) => Number(b.disagreement) - Number(a.disagreement),
  );
}
