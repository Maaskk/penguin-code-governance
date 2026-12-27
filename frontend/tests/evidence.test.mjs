import { test } from "node:test";
import assert from "node:assert/strict";
import { readEvidence, groupEvidence } from "../src/lib/evidence.ts";
const report = (name, level, line = 1) =>
  JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name } },
        invocations: [{ executionSuccessful: false }],
        results: [
          {
            level,
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/a" },
                  region: { startLine: line },
                },
              },
            ],
          },
        ],
      },
    ],
  });
test("Preserve scanner results and distinguish lines", () => {
  const first = readEvidence(report("A", "error"));
  assert.ok(first.partial);
  const groups = groupEvidence([
    ...first.items,
    ...readEvidence(report("B", "note")).items,
    ...readEvidence(report("B", "warning", 2)).items,
  ]);
  assert.equal(groups.length, 2);
  assert.equal(groups[0].items.length, 2);
  assert.ok(groups[0].disagreement);
  assert.ok(!groups[1].disagreement);
});
test("Reject invalid inputs and count skipped locations", () => {
  assert.throws(() => readEvidence("{}"));
  assert.throws(() => readEvidence("!"));
  assert.equal(readEvidence(report("A", "warning", 0)).unlocated, 1);
});

test("Benchmark exports share locations across file URIs and use rule defaults", async () => {
  const { readFileSync } = await import("node:fs");
  const { createHash } = await import("node:crypto");
  const { courseMapping } = await import("../src/lib/evidence.ts");
  const items = ["semgrep", "pmd"].flatMap((tool) => {
    const raw = readFileSync(
      new URL(
        "../../docs/research/r0/head-" + tool + ".sarif",
        import.meta.url,
      ),
      "utf8",
    );
    const reportSha256 = createHash("sha256").update(raw).digest("hex");
    return readEvidence(raw).items.map((row) => ({ ...row, reportSha256 }));
  });
  const groups = groupEvidence(items);
  assert.equal(groups.filter((group) => courseMapping(group)).length, 8);
  const copy = structuredClone(groups[0]);
  copy.items[0].reportSha256 = "changed";
  assert.equal(courseMapping(copy), null);
  assert.equal(items.length, 50);
  assert.equal(groups.length, 42);
  assert.equal(groups.filter((group) => group.disagreement).length, 8);
  assert.ok(groups[0].items.some((row) => row.path.startsWith("file:///")));
});

import { pendingDecision, reviewRecord } from "../src/lib/evidence.ts";
const pair = groupEvidence([
  ...readEvidence(report("Semgrep", "note")).items,
  ...readEvidence(report("CodeQL", "warning")).items,
])[0];
test("A severity difference keeps both ratings and leaves review pending", () => {
  const decision = reviewRecord(pair, pendingDecision, false);
  assert.equal(decision.recommendation.priority, "warning");
  assert.equal(decision.reviewer.outcome, "pending");
  assert.equal(decision.reviewer.priority, "");
  assert.deepEqual(
    pair.items.map((item) => item.level),
    ["note", "warning"],
  );
});
test("Unresolved locations and partial coverage can only be deferred", () => {
  const proposed = {
    ...pendingDecision,
    reviewer: "Reviewer",
    reason: "Both observations refer to the same style policy.",
    priority: "note",
    outcome: "accepted",
    applicability: "out-of-scope",
  };
  for (const identity of ["separate", "unresolved", "same"]) {
    const record = reviewRecord(pair, { ...proposed, identity }, false);
    assert.equal(record.missing.length === 0, identity === "same");
  }
  assert.ok(
    reviewRecord(pair, { ...proposed, identity: "same" }, true).missing.length,
  );
  assert.equal(
    reviewRecord(pair, { ...proposed, outcome: "deferred" }, true).missing
      .length,
    0,
  );
});
test("Require a citation for an ASVS proposal and clear obsolete mappings", () => {
  const proposal = {
    ...pendingDecision,
    applicability: "candidate",
    requirement: "v5.0.0-11.4.1",
  };
  assert.ok(reviewRecord(pair, proposal, false).missing.length);
  const cited = { ...proposal, citation: "Review record 1" };
  assert.equal(reviewRecord(pair, cited, false).missing.length, 0);
  assert.ok(
    reviewRecord(pair, { ...cited, requirement: "abc" }, false).missing.length,
  );
  const draft = reviewRecord(
    pair,
    { ...cited, applicability: "unknown" },
    false,
  );
  assert.equal(draft.reviewer.requirement, "");
  assert.equal(draft.reviewer.citation, "");
});

import { folderChecks, folderSummary } from "../src/lib/projectFiles.ts";
test("large project breakdown preserves counts across packages", () => {
  const paths = [
    "README.md",
    "apps/site/package.json",
    "apps/site/tests/view.js",
    "services/core/pom.xml",
    "services/core/src/JobTest.java",
    "__proto__/foo/one.ts",
  ];
  const rows = folderSummary(paths);
  assert.equal(
    rows.reduce((n, r) => n + r.files, 0),
    paths.length,
  );
  assert.deepEqual(
    rows.find((r) => r.name === "services/core/"),
    { name: "services/core/", files: 2, tests: 1, manifests: 1 },
  );
  assert.equal(folderChecks(paths)[2].status, "incomplete");
  assert.equal(
    folderChecks([".github/workflows/test.yml"])[2].status,
    "passed",
  );
});
