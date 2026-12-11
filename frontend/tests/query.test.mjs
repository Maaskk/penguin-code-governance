import assert from "node:assert/strict";
import { test } from "node:test";
import {
  groupByRepo,
  inboxQuery,
  jobPath,
  repoPath,
  roomPath,
  runPath,
  withFilter,
  withPage,
} from "../src/lib/query.ts";

test("inbox query keeps only backend-supported filters and snapshot", () => {
  const q = new URLSearchParams(
    inboxQuery(
      new URLSearchParams(
        "q=md5&status=open&owner=me&priority=error&density=compact&selected=r/x&offset=25&through_event=6&through_report=4",
      ),
    ),
  );
  assert.equal(q.get("q"), "md5");
  assert.equal(q.get("status"), "open");
  assert.equal(q.get("owner"), "me");
  assert.equal(q.get("offset"), "25");
  assert.equal(q.get("through_event"), "6");
  assert.equal(q.get("through_report"), "4");
  assert.equal(q.get("limit"), "25");
  for (const dropped of ["priority", "density", "selected"])
    assert.equal(q.has(dropped), false, dropped);
});

test("empty inbox params still page by 25", () => {
  assert.equal(inboxQuery(new URLSearchParams("")), "limit=25");
});

test("changing a filter restarts paging and drops the frozen snapshot", () => {
  const next = withFilter(
    new URLSearchParams(
      "q=a&offset=50&through_event=9&through_report=3&selected=r/1",
    ),
    "status",
    "reviewed",
  );
  assert.equal(next.get("status"), "reviewed");
  assert.equal(next.get("q"), "a");
  for (const k of ["offset", "through_event", "through_report", "selected"])
    assert.equal(next.has(k), false, k);
  assert.equal(
    withFilter(new URLSearchParams("status=open"), "status", "").has("status"),
    false,
  );
});

test("paging freezes the snapshot and clamps offset", () => {
  const next = withPage(new URLSearchParams("q=a&selected=r/1"), 25, {
    through_event: 12,
    through_report: 4,
  });
  assert.equal(next.get("offset"), "25");
  assert.equal(next.get("through_event"), "12");
  assert.equal(next.get("through_report"), "4");
  assert.equal(next.get("q"), "a");
  assert.equal(next.has("selected"), false);
  assert.equal(
    withPage(new URLSearchParams(""), -25, {
      through_event: 1,
      through_report: 1,
    }).get("offset"),
    "0",
  );
});

test("groupByRepo keeps server order and counts distinct revisions", () => {
  const runs = [
    { id: "1", repo: "b/two", commit: "c1", findings: 3, title: "t" },
    { id: "2", repo: "a/one", commit: "c9", findings: 2, title: "t" },
    { id: "3", repo: "b/two", commit: "c1", findings: 1, title: "t" },
    { id: "4", repo: "b/two", commit: "c0", findings: 4, title: "t" },
  ];
  const groups = groupByRepo(runs);
  assert.deepEqual(
    groups.map((g) => g.repo),
    ["b/two", "a/one"],
  );
  assert.deepEqual(
    groups[0].runs.map((r) => r.id),
    ["1", "3", "4"],
  );
  assert.equal(groups[0].revisions, 2);
  assert.equal(groups[0].observations, 8);
  assert.equal(groups[1].revisions, 1);
  assert.deepEqual(groupByRepo([]), []);
});

test("paths encode identifiers but keep the repository slash", () => {
  assert.equal(roomPath("a/b", "c d"), "/runs/a%2Fb/cases/c%20d");
  assert.equal(runPath("r1"), "/runs/r1");
  assert.equal(runPath("r1", "agents"), "/runs/r1?tab=agents");
  assert.equal(jobPath("r1", "j#1"), "/runs/r1/jobs/j%231");
  assert.equal(
    repoPath("example/payments-service"),
    "/repositories/example/payments-service",
  );
  assert.equal(repoPath("own er/na?me"), "/repositories/own%20er/na%3Fme");
});
