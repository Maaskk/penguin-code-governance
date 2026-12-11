import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError, detailText, explain, TIMEOUT } from "../src/lib/errors.ts";

test("409 detail exposes the server's current version", () => {
  const e = new ApiError(409, { message: "Investigation changed", version: 4 });
  assert.equal(e.status, 409);
  assert.equal(e.currentVersion, 4);
  assert.match(e.message, /409 Investigation changed/);
  assert.equal(new ApiError(409, "Audit changed").currentVersion, undefined);
  assert.equal(new ApiError(409, { version: "4" }).currentVersion, undefined);
});

test("detailText handles FastAPI string, validation list and object details", () => {
  assert.equal(detailText("Unknown scan"), "Unknown scan");
  assert.equal(
    detailText([{ msg: "Field required" }, { msg: "String too short" }]),
    "Field required; String too short",
  );
  assert.equal(
    detailText({ message: "Execution receipt changed", version: 2 }),
    "Execution receipt changed",
  );
  assert.equal(detailText(undefined, "Not Found"), "Not Found");
  assert.equal(detailText({ other: 1 }, "fallback"), "fallback");
});

test("explain gives honest titles per status", () => {
  const titles = Object.fromEntries(
    [TIMEOUT, 401, 403, 404, 409, 422, 429, 503, 500].map((s) => [
      s,
      explain(s).title,
    ]),
  );
  assert.deepEqual(titles, {
    0: "No response",
    401: "Sign-in required",
    403: "Not permitted",
    404: "Not found",
    409: "Changed by someone else",
    422: "Not accepted",
    429: "Queue full",
    503: "Unavailable",
    500: "Request failed",
  });
});

test("404 never distinguishes missing from out of scope", () => {
  const e = explain(404, "Unknown scan", "this scan");
  assert.match(e.body, /does not exist or is outside your repository scope/);
  assert.match(e.body, /this scan/);
  assert.doesNotMatch(e.body, /Unknown scan/);
});

test("server detail is passed through for 403, 409, 422 and 503", () => {
  assert.match(
    explain(403, "A named reviewer account is required").body,
    /A named reviewer account is required/,
  );
  assert.match(
    explain(409, { message: "Investigation changed", version: 3 }).body,
    /Investigation changed.*draft is kept/,
  );
  assert.equal(
    explain(422, "Choose a reviewer with repository access").body,
    "Choose a reviewer with repository access",
  );
  assert.equal(
    explain(503, "Verified source unavailable for this observation").body,
    "Verified source unavailable for this observation",
  );
  assert.match(explain(500).body, /HTTP 500/);
  assert.equal(explain(0).tone, "error");
  assert.equal(explain(404).tone, "neutral");
});
