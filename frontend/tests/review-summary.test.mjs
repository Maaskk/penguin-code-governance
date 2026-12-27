import { test } from "node:test";
import assert from "node:assert/strict";
import { reviewSummary } from "../src/lib/reviewSummary.ts";

test("folder reviews describe file presence and execution limits", () => {
  assert.match(reviewSummary("folder", "passed"), /matching file paths/);
  assert.match(reviewSummary("folder", "incomplete"), /paths were missing/);
  for (const outcome of ["passed", "incomplete"]) {
    assert.match(
      reviewSummary("folder", outcome),
      /ran no project tests or scanners/,
    );
  }
});

test("GitHub reviews distinguish successful runs from absent runs", () => {
  assert.match(reviewSummary("github", "passed"), /checks passed/);
  assert.match(reviewSummary("github", "empty"), /No matching workflow runs/);
});
