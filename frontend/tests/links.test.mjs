import assert from "node:assert/strict";
import { test } from "node:test";
import { classicDestination, LEGACY_VIEWS } from "../src/links.ts";

test("classic bookmark preserves selected observation and escapes identifiers", () => {
  assert.equal(
    classicDestination("?run=a%2Fb&case=c%20d", "#observation-12"),
    "/runs/a%2Fb/cases/c%20d?observation=12",
  );
});

test("classic workspace sections map to current tabs and pages", () => {
  assert.equal(classicDestination("?run=a", "#studio"), "/runs/a?tab=agents");
  assert.equal(
    classicDestination("?run=a", "#delivery"),
    "/runs/a?tab=pipelines",
  );
  assert.equal(
    classicDestination("?run=a", "#explorer"),
    "/runs/a?tab=evidence",
  );
  assert.equal(classicDestination("?run=a", "#activity"), "/activity");
  assert.equal(classicDestination("", "#catalog"), "/repositories");
  assert.equal(classicDestination("?run=a", "#global-inbox"), "/inbox");
});

test("no run and no known fragment leaves the address alone", () => {
  assert.equal(classicDestination("?q=missing", ""), undefined);
  assert.equal(classicDestination("", ""), undefined);
});

test("run without case opens the scan; unknown fragment is ignored", () => {
  assert.equal(classicDestination("?run=r1", ""), "/runs/r1");
  assert.equal(
    classicDestination("?run=r1&case=c1", "#nonsense"),
    "/runs/r1/cases/c1",
  );
});

test("prototype ?view= names map to current tab ids", () => {
  assert.equal(LEGACY_VIEWS["Agent Studio"], "agents");
  assert.equal(LEGACY_VIEWS.Investigations, "findings");
  assert.equal(LEGACY_VIEWS.Pipelines, "pipelines");
  assert.equal(LEGACY_VIEWS["Submit report"], "submit");
  // Research had no RC endpoint; it lands on the overview instead of a broken tab.
  assert.equal(LEGACY_VIEWS.Research, "overview");
});
