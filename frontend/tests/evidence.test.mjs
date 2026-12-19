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
  const items = ["semgrep", "pmd"].flatMap(
    (tool) =>
      readEvidence(
        readFileSync(
          new URL(
            "../../docs/research/r0/head-" + tool + ".sarif",
            import.meta.url,
          ),
          "utf8",
        ),
      ).items,
  );
  const groups = groupEvidence(items);
  assert.equal(items.length, 50);
  assert.equal(groups.length, 42);
  assert.equal(groups.filter((group) => group.disagreement).length, 8);
  assert.ok(groups[0].items.some((row) => row.path.startsWith("file:///")));
});
