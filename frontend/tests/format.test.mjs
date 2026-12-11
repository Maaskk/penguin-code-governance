import assert from "node:assert/strict";
import { test } from "node:test";
import {
  formatDuration,
  formatTime,
  humanize,
  levelLabel,
  levelRank,
  parseTime,
  plural,
  relativeTime,
  shortPath,
  shortSha,
  splitRepo,
  statusTone,
} from "../src/lib/format.ts";

test("shortSha truncates and marks missing values", () => {
  assert.equal(
    shortSha("12b1911cfb1a04a1d734e397c70b6d0c4d600a57"),
    "12b1911c",
  );
  assert.equal(shortSha("12b1911cfb1a04a1", 12), "12b1911cfb1a");
  assert.equal(shortSha(null), "—");
  assert.equal(shortSha(""), "—");
});

test("humanize turns machine states into sentence case", () => {
  assert.equal(humanize("awaiting_evidence"), "Awaiting evidence");
  assert.equal(humanize("operator_profile_only"), "Operator profile only");
  assert.equal(humanize("dependency-track"), "Dependency track");
  assert.equal(humanize(null), "Not recorded");
  assert.equal(humanize(""), "Not recorded");
});

test("levelRank orders SARIF levels with unknown last", () => {
  const sorted = ["note", "unknown", "error", "warning", undefined].sort(
    (a, b) => levelRank(a) - levelRank(b),
  );
  assert.deepEqual(sorted.slice(0, 3), ["error", "warning", "note"]);
  assert.equal(levelRank("unknown"), 3);
  assert.equal(levelRank(null), 3);
  assert.equal(levelLabel("unknown"), "Unknown");
  assert.equal(levelLabel("error"), "Error");
});

test("parseTime reads SQLite CURRENT_TIMESTAMP as UTC and ISO with offset", () => {
  assert.equal(
    parseTime("2026-12-11 20:41:47").toISOString(),
    "2026-12-11T20:41:47.000Z",
  );
  assert.equal(
    parseTime("2026-12-11T20:41:47.446142+00:00").toISOString(),
    "2026-12-11T20:41:47.446Z",
  );
  assert.equal(
    parseTime("2026-12-11T22:41:47+02:00").toISOString(),
    "2026-12-11T20:41:47.000Z",
  );
  // Worker checkpoints record epoch seconds.
  assert.equal(
    parseTime(1797021707).toISOString(),
    new Date(1797021707000).toISOString(),
  );
  assert.equal(parseTime(undefined), undefined);
  assert.equal(parseTime("not a time"), undefined);
});

test("formatTime is UTC and explicit about missing values", () => {
  assert.equal(formatTime("2026-12-11 20:41:47"), "2026-12-11 20:41 UTC");
  assert.equal(formatTime(undefined), "Time not recorded");
});

test("formatDuration only reports measured durations", () => {
  assert.equal(formatDuration(undefined), undefined);
  assert.equal(formatDuration(null), undefined);
  assert.equal(formatDuration(-1), undefined);
  assert.equal(formatDuration(Number.NaN), undefined);
  assert.equal(formatDuration("12"), undefined);
  assert.equal(formatDuration(0), "<1 ms");
  assert.equal(formatDuration(2), "2 ms");
  assert.equal(formatDuration(1500), "1.50 s");
});

test("relativeTime with a fixed clock", () => {
  const now = Date.parse("2026-12-11T21:00:00Z");
  assert.equal(relativeTime("2026-12-11 20:59:30", now), "just now");
  assert.equal(relativeTime("2026-12-11 20:59:00", now), "1 minute ago");
  assert.equal(relativeTime("2026-12-11 19:00:00", now), "2 hours ago");
  assert.equal(relativeTime("2026-12-08 21:00:00", now), "3 days ago");
  assert.equal(relativeTime("2026-12-12 21:00:00", now), "in the future");
  assert.equal(relativeTime(undefined, now), "time not recorded");
});

test("shortPath keeps the file name and parent", () => {
  assert.equal(
    shortPath("src/main/java/com/example/payments/InvoiceQuery.java"),
    "…/payments/InvoiceQuery.java",
  );
  assert.equal(shortPath("app/admin.py"), "app/admin.py");
  assert.equal(shortPath("README.md"), "README.md");
  assert.equal(shortPath(undefined), "");
});

test("plural and splitRepo", () => {
  assert.equal(plural(1, "scan"), "1 scan");
  assert.equal(plural(2, "repository", "repositories"), "2 repositories");
  assert.equal(plural(1200, "row"), "1,200 rows");
  assert.deepEqual(splitRepo("example/payments-service"), {
    owner: "example",
    name: "payments-service",
  });
  assert.deepEqual(splitRepo("solo"), { owner: "", name: "solo" });
});

test("statusTone never paints a recorded state as verified", () => {
  const states = [
    "complete",
    "success",
    "captured",
    "published",
    "found",
    "allow",
    "review_ready",
    "incomplete",
    "awaiting_evidence",
    "interrupted",
    "timed_out",
    "insufficient_evidence",
    "review",
    "deferred",
    "in_progress",
    "queued",
    "running",
    "selected_scope_only",
    "failed",
    "failure",
    "deny",
    "cancelled",
    "missing",
    "invalid",
    "interface_unspecified",
    "investigating",
    "open",
    "confirmed",
    "reviewed",
    "dismissed",
    "operator_profile_only",
    "not_requested",
    undefined,
    null,
    "",
  ];
  for (const s of states) assert.notEqual(statusTone(s), "ok", String(s));
  assert.equal(statusTone("failure"), "error");
  assert.equal(statusTone("incomplete"), "warn");
  assert.equal(statusTone("allow"), "neutral");
  assert.equal(statusTone("operator_profile_only"), "muted");
});
