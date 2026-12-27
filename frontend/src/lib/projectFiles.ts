const rules: [string, RegExp, string][] = [
  [
    "Project overview",
    /^readme(?:\..+)?$/i,
    "Add a root README with setup and verification steps.",
  ],
  [
    "Test files",
    /(^|\/)(__tests__|tests?|spec)\/|(^|\/)test_[^/]+\.py$|\.(test|spec)\.|Test\.java$/i,
    "Check the test layout or add a small regression test.",
  ],
  [
    "CI configuration",
    /^(\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.yml|Jenkinsfile|azure-pipelines\.yml)$/i,
    "Verify which automation runs before a merge.",
  ],
  [
    "Dependency metadata",
    /(^|\/)(package\.json|pyproject\.toml|requirements[^/]*\.txt|pom\.xml|go\.mod|Cargo\.toml|build\.gradle(\.kts)?|Gemfile|composer\.json|[^/]+\.csproj)$/i,
    "Document dependencies or explain why none are needed.",
  ],
];
export function folderChecks(paths: string[]) {
  return rules.map(([name, pattern, missing]) => {
    const found = paths.filter((path) => pattern.test(path));
    return {
      name,
      status: found.length ? ("passed" as const) : ("incomplete" as const),
      detail: found.length ? found.length + " matching · " + found[0] : missing,
    };
  });
}

export function folderSummary(paths: string[]) {
  const totals = new Map<
    string,
    { name: string; files: number; tests: number; manifests: number }
  >();
  for (const path of paths) {
    const parts = path.split("/");
    const name =
      parts.length === 1
        ? "(root)"
        : parts.slice(0, Math.min(2, parts.length - 1)).join("/") + "/";
    const row = totals.get(name) ?? { name, files: 0, tests: 0, manifests: 0 };
    row.files++;
    if (rules[1][1].test(path)) row.tests++;
    if (rules[3][1].test(path)) row.manifests++;
    totals.set(name, row);
  }
  return [...totals.values()].sort(
    (a, b) => b.files - a.files || a.name.localeCompare(b.name),
  );
}
