const explanations = {
  empty:
    "No matching workflow runs were returned. Check the default branch and workflow permissions.",
  incomplete:
    "Some evidence is missing or unfinished. Verify the items below before deciding.",
  failed:
    "At least one workflow failed. Review its log and repeat the relevant test after the fix.",
  passed:
    "All listed checks passed within this scope. Review coverage before accepting.",
};
export function reviewSummary(
  source: string,
  concern: keyof typeof explanations,
) {
  if (source === "folder") {
    return concern === "passed"
      ? "All four project structure checks found matching file paths. This folder review ran no project tests or scanners."
      : "Some expected file paths were missing. This folder review ran no project tests or scanners.";
  }
  return explanations[concern];
}
