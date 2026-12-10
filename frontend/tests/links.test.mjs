import assert from "node:assert/strict";
import { test } from "node:test";
import { classicDestination } from "../src/links.ts";
test("legacy bookmark preserves selected observation and escapes identifiers", () => {
  assert.equal(
    classicDestination("?run=a%2Fb&case=c%20d", "#observation-12"),
    "/runs/a%2Fb/cases/c%20d?observation=12",
  );
});
test("legacy workspace sections retain their purpose", () => {
  assert.equal(
    classicDestination("?run=a", "#studio"),
    "/runs/a?view=Agent%20Studio",
  );
  assert.equal(classicDestination("?run=a", "#activity"), "/activity");
  assert.equal(classicDestination("?q=missing", ""), undefined);
  assert.equal(classicDestination("?run=a", "#global-inbox"), "/");
});
