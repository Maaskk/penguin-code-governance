import assert from "node:assert/strict";
import { test } from "node:test";
import {
  OPERATIONS,
  operation,
  passwordRules,
  safeReturnTo,
} from "../src/lib/contracts.ts";
import { CATEGORIES, TOOLS, filterTools, toolById } from "../src/lib/tools.ts";

test("every proposed operation documents input, response and permission", () => {
  for (const [id, op] of Object.entries(OPERATIONS)) {
    for (const k of ["title", "input", "response", "permission"])
      assert.ok(op[k]?.length > 0, `${id}.${k}`);
  }
});

test("returnTo only accepts same-app relative paths", () => {
  assert.equal(safeReturnTo("/runs/abc"), "/runs/abc");
  assert.equal(safeReturnTo("//evil.example"), "/");
  assert.equal(safeReturnTo("https://evil.example/x"), "/");
  assert.equal(safeReturnTo(null), "/");
  assert.equal(safeReturnTo("/%2fexample.com"), "/");
  assert.equal(safeReturnTo("/login"), "/");
});

test("password rules require length, mix and confirmation", () => {
  assert.ok(passwordRules("short1").some((r) => !r.ok));
  assert.ok(
    passwordRules("longenough12345", "longenough12345").every((r) => r.ok),
  );
  assert.ok(
    passwordRules("longenough12345", "different12345").some(
      (r) => r.id === "match" && !r.ok,
    ),
  );
});

test("tool catalog has unique ids, known categories and searchable names", () => {
  const ids = new Set(TOOLS.map((t) => t.id));
  assert.equal(ids.size, TOOLS.length);
  for (const t of TOOLS) assert.ok(CATEGORIES.includes(t.category), t.id);
  assert.equal(toolById("defectdojo")?.name, "DefectDojo");
  assert.ok(filterTools("semgrep", "").some((t) => t.id === "semgrep"));
  assert.equal(toolById("nope"), undefined);
});
