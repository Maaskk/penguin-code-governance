export type Observation = {
  reportSha256?: string;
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

export type Decision = {
  identity: "unresolved" | "same" | "separate";
  outcome: "pending" | "accepted" | "dismissed" | "deferred";
  priority: string;
  reviewer: string;
  reason: string;
  applicability: "unknown" | "candidate" | "out-of-scope";
  requirement: string;
  citation: string;
};

export const pendingDecision: Decision = {
  identity: "unresolved",
  outcome: "pending",
  priority: "",
  reviewer: "",
  reason: "",
  applicability: "unknown",
  requirement: "",
  citation: "",
};

export function recommend(group: Group) {
  const levels = ["error", "warning", "note"];
  const ratings = new Set(group.items.map((row) => row.level));
  const priority = levels.find((level) => ratings.has(level));
  const repeated =
    new Set(group.items.map((row) => row.tool.toLowerCase())).size !==
    group.items.length;
  const unresolved = [...ratings].some((level) => !levels.includes(level));
  let explanation = "The recorded levels agree.";
  if (ratings.size > 1)
    explanation =
      "The levels differ. Penguin keeps the highest reported level for triage.";
  if (group.items.length === 1)
    explanation = "Only one observation is available at this location.";
  if (unresolved)
    explanation += " A missing or unranked level requires review.";
  if (repeated)
    explanation +=
      " One tool reported this line more than once. Check each observation separately.";
  return { priority: priority ?? "unrated", explanation, repeated, unresolved };
}

export function reviewRecord(
  group: Group,
  decision: Decision,
  incomplete: boolean,
) {
  const recommendation = recommend(group);
  const missing: string[] = [];
  const input = { ...decision };
  for (const key of ["reviewer", "reason", "requirement", "citation"] as const)
    input[key] = input[key].trim();
  if (input.applicability !== "candidate") {
    input.requirement = "";
    input.citation = "";
  } else {
    if (!/^v\d+\.\d+\.\d+-\d+\.\d+\.\d+$/i.test(input.requirement))
      missing.push("Enter a versioned ASVS reference such as v5.0.0-11.4.1.");
    if (!input.citation)
      missing.push("Cite the evidence for the proposed requirement.");
  }
  if (input.outcome !== "pending") {
    if (!input.reviewer || !input.reason)
      missing.push("Add the reviewer name and the reason for the decision.");
    if (input.outcome !== "deferred") {
      if (incomplete)
        missing.push("Resolve incomplete coverage or defer the case.");
      if (group.items.length > 1 && input.identity !== "same")
        missing.push(
          "Verify that the observations refer to the same issue or defer the location.",
        );
      if (!input.priority) missing.push("Select the reviewed priority.");
      if (input.applicability === "unknown")
        missing.push("Record ASVS applicability or defer the case.");
    }
  }
  return {
    recommendation,
    reviewer: input,
    missing,
    archivedAssessment: courseMapping(group),
  };
}

// Restrict this archived course annotation to the exact two admitted reports.
const courseRecord = {
  reference: "v5.0.0-11.4.1",
  source:
    "https://github.com/OWASP/ASVS/blob/5cf9b032440be53ce345ab3c130fda46ba1ce7a2/5.0/en/0x20-V11-Cryptography.md#L66",
  receipt: "c0510f9b70e0148cafbd2f17dda7b54028c173c48760d93a8695e5333c97777c",
  inputs: [
    "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
    "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  ],
};

export function courseMapping(group: Group) {
  if (!group.disagreement || group.items.length !== courseRecord.inputs.length)
    return null;
  const sources = new Set(group.items.map((item) => item.reportSha256));
  if (!courseRecord.inputs.every((hash) => sources.has(hash))) return null;
  return {
    ...courseRecord,
    status: "insufficient_evidence",
    question:
      "What evidence shows that this requirement applies to the observed behavior?",
  };
}
