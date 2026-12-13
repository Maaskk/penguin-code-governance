/**
 * Browser acceptance journey against the disposable backend
 * (frontend/scripts/dev_backend.py). Synthetic/public fixtures only.
 *
 *   WORKSPACE_STATE=<state dir printed by dev_backend.py> \
 *   [CHROME_BIN=<chromium>] [SCREENSHOTS=docs/frontend/screenshots] \
 *   node frontend/tests/browser/journey.mjs
 *
 * Uses the root Playwright devDependency and frontend axe-core.
 */
import assert from "node:assert/strict";
import { readFileSync, mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../../..");
const require = createRequire(join(root, "package.json"));
const { chromium } = require("playwright");
const axeSource = readFileSync(
  join(root, "frontend/node_modules/axe-core/axe.min.js"),
  "utf8",
);

const state = process.env.WORKSPACE_STATE;
if (!state)
  throw new Error("Set WORKSPACE_STATE to the dev_backend.py state directory");
const creds = JSON.parse(readFileSync(join(state, "credentials.json"), "utf8"));
const APP = creds.base + "/workspace/app";
const shots = process.env.SCREENSHOTS
  ? resolve(process.env.SCREENSHOTS)
  : undefined;
if (shots) mkdirSync(shots, { recursive: true });

const results = [];
const a11y = [];
async function step(name, fn) {
  const started = Date.now();
  try {
    await fn();
    results.push({ name, ok: true, ms: Date.now() - started });
    console.log(`  ✓ ${name}`);
  } catch (e) {
    results.push({
      name,
      ok: false,
      error: String(e?.message || e).split("\n")[0],
    });
    console.log(
      `  ✗ ${name}\n      ${String(e?.message || e)
        .split("\n")
        .slice(0, 3)
        .join("\n      ")}`,
    );
  }
}

const browser = await chromium.launch({
  executablePath: process.env.CHROME_BIN || undefined,
});
async function session(user, width = 1440, height = 900) {
  const context = await browser.newContext({
    viewport: { width, height },
    httpCredentials: user
      ? { username: user, password: creds.password }
      : undefined,
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  page.errors = [];
  page.on("pageerror", (e) => page.errors.push(String(e)));
  return page;
}
async function open(page, path) {
  await page.goto(APP + path);
  await page.waitForLoadState("networkidle");
}
async function shot(page, name) {
  if (shots)
    await page.screenshot({
      path: join(shots, name + ".jpg"),
      type: "jpeg",
      quality: 82,
      fullPage: false,
    });
}
async function axe(page, label) {
  await page.evaluate(axeSource);
  const r = await page.evaluate(async () => {
    // eslint-disable-next-line no-undef
    const out = await axe.run(document, { resultTypes: ["violations"] });
    return out.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      nodes: v.nodes.length,
      target: v.nodes[0]?.target?.join(" "),
    }));
  });
  a11y.push({ label, violations: r });
  return r.filter((v) => v.impact === "serious" || v.impact === "critical");
}
async function noHorizontalScroll(page) {
  const { sw, w } = await page.evaluate(() => ({
    sw: document.documentElement.scrollWidth,
    w: window.innerWidth,
  }));
  assert.ok(sw <= w + 1, `page scrolls horizontally: ${sw} > ${w}`);
}

const runs = creds.runs;
/** Direct API read for test setup; retries once if a reused keep-alive socket was closed by the server. */
async function getJson(page, path) {
  for (let attempt = 0; ; attempt++) {
    try {
      const r = await page.request.get(creds.base + path);
      assert.equal(r.status(), 200, path);
      return await r.json();
    } catch (e) {
      if (attempt || !/ECONNRESET|socket hang up/.test(String(e))) throw e;
    }
  }
}
const sqlCase = await (async () => {
  const p = await session("dev-reviewer");
  const ws = await getJson(p, `/api/workspace/${runs.head}`);
  await p.context().close();
  const byFile = (f) =>
    ws.investigations.find((i) => (i.file || "").endsWith(f)).id;
  return { sql: byFile("InvoiceQuery.java"), md5: byFile("LedgerExport.java") };
})();
const room = (run, id) => `/runs/${run}/cases/${id}`;

console.log("Reviewer at 1440 px");
const reviewer = await session("dev-reviewer");
await step("overview shows live queue totals", async () => {
  await open(reviewer, "/");
  await reviewer.getByText("Assigned to you", { exact: true }).waitFor();
  await reviewer
    .locator(".hero h1")
    .getByText(/findings are ready for human review/)
    .waitFor();
  const value = await reviewer.locator(".kpi .kpi-value").first().innerText();
  assert.match(value, /^\d+$/);
  assert.match(await reviewer.locator(".donut-total").textContent(), /^\d+$/);
  assert.deepEqual(
    await axe(reviewer, "overview"),
    [],
    JSON.stringify(a11y.at(-1)),
  );
  await shot(reviewer, "01-overview");
});
await step("inbox keyboard selection and open", async () => {
  await open(reviewer, "/inbox");
  const rows = reviewer.locator(".inbox-table tbody tr");
  assert.ok((await rows.count()) > 3);
  await rows.first().focus();
  await reviewer.keyboard.press("j");
  await reviewer.keyboard.press("j");
  // Router updates are transitions; wait for the selection to render rather than racing it.
  const third = await rows.nth(2).getAttribute("data-key");
  await reviewer
    .locator(`.inbox-table tbody tr[aria-selected="true"][data-key="${third}"]`)
    .waitFor();
  assert.match(reviewer.url(), /selected=/);
  assert.deepEqual(await axe(reviewer, "inbox"), []);
  await shot(reviewer, "02-inbox");
  await reviewer.keyboard.press("Enter");
  await reviewer.waitForURL(/\/cases\//);
});
await step("inbox filter is URL-backed and survives reload", async () => {
  await open(reviewer, "/inbox?status=awaiting_evidence");
  await reviewer.locator(".inbox-table tbody tr").first().waitFor();
  await reviewer.reload();
  await reviewer.waitForLoadState("networkidle");
  const statuses = await reviewer
    .locator(".inbox-table tbody tr .badge")
    .allInnerTexts();
  assert.ok(
    statuses.length > 0 &&
      statuses.every((s) => s.includes("Awaiting evidence")),
    statuses.join(","),
  );
});
await step("room shows verified source with the reported line", async () => {
  await open(reviewer, room(runs.head, sqlCase.sql));
  await reviewer.getByText("Bytes verified at this revision").waitFor();
  const hit = await reviewer.locator(".code-line.hit .lc").innerText();
  assert.match(hit, /executeQuery/);
  assert.equal(await reviewer.locator(".code-line.hit .ln").innerText(), "18");
  assert.deepEqual(await axe(reviewer, "room-verified"), []);
  await shot(reviewer, "03-room-verified-source");
});
await step("room reload and back keep the route", async () => {
  await reviewer.reload();
  await reviewer.getByText("Bytes verified at this revision").waitFor();
  await reviewer.goBack();
  await reviewer.waitForURL(/\/inbox|\/cases\//);
});
await step("source unavailable is explicit, never fabricated", async () => {
  const ws = await getJson(reviewer, `/api/workspace/${runs.public}`);
  await open(reviewer, room(runs.public, ws.investigations[0].id));
  await reviewer.getByText("Source not verified").waitFor();
  assert.equal(await reviewer.locator("pre.code").count(), 0);
  await shot(reviewer, "04-room-source-unavailable");
});
await step("secret candidate source is restricted", async () => {
  const ws = await getJson(reviewer, `/api/workspace/${runs.secret}`);
  await open(reviewer, room(runs.secret, ws.investigations[0].id));
  await reviewer.getByText("Source restricted").waitFor();
  assert.equal(
    await reviewer
      .getByRole("button", { name: "Ask local model for a question" })
      .count(),
    0,
  );
  await shot(reviewer, "05-room-restricted");
});

await step("409 conflict keeps the draft and saves after refresh", async () => {
  const lead = await session("dev-lead");
  await open(reviewer, room(runs.head, sqlCase.md5));
  await open(lead, room(runs.head, sqlCase.md5));
  const draft =
    "Fingerprints are stored beside exports only; no integrity decision depends on them.";
  const form = reviewer.getByRole("form", {
    name: "Add a note or evidence request",
  });
  await form.locator("textarea").fill(draft);
  await lead
    .getByRole("form", { name: "Add a note or evidence request" })
    .locator("textarea")
    .fill("Lead comment that lands first.");
  await lead.getByRole("button", { name: "Add comment" }).click();
  await lead.getByText("Saved to the review history.").waitFor();
  await form.getByRole("button", { name: "Add comment" }).click();
  await reviewer.getByText(/Changed by someone else/).waitFor();
  assert.equal(await form.locator("textarea").inputValue(), draft);
  await shot(reviewer, "06-room-409-conflict");
  await reviewer.getByText("Lead comment that lands first.").waitFor();
  await form.getByRole("button", { name: "Add comment" }).click();
  await reviewer.getByText("Saved to the review history.").waitFor();
  await reviewer.locator(".timeline").getByText(draft).waitFor();
  await lead.context().close();
});
await step(
  "decision is recorded separately from scanner evidence",
  async () => {
    await open(reviewer, room(runs.head, sqlCase.sql));
    const form = reviewer.getByRole("form", {
      name: "Record a human decision",
    });
    await form.getByLabel("Confirmed").check();
    await form
      .getByLabel("Reason")
      .fill(
        "customerId reaches executeQuery without parameterization at line 18.",
      );
    await form.getByRole("button", { name: "Record decision" }).click();
    await reviewer.getByText("Saved to the review history.").waitFor();
    await reviewer
      .locator(".decision-card.decided")
      .getByText("Confirmed · Error priority")
      .waitFor();
    await reviewer
      .locator(".claim")
      .getByText("Original record · immutable")
      .waitFor();
  },
);
await step("server-side validation (422) is shown verbatim", async () => {
  const form = reviewer.getByRole("form", { name: "Assign owner" });
  await form.locator("input").fill("dev-viewer");
  await form.getByRole("button", { name: "Assign" }).click();
  await reviewer
    .getByText(/Choose a reviewer with repository access/)
    .waitFor();
});
await step("scan sections render real receipts", async () => {
  await open(reviewer, `/runs/${runs.head}`);
  await reviewer.getByText("Partial coverage: bandit").waitFor();
  assert.deepEqual(await axe(reviewer, "run-overview"), []);
  await shot(reviewer, "07-scan-overview");
  await open(reviewer, `/runs/${runs.head}?tab=evidence`);
  await reviewer.getByRole("table").waitFor();
  await shot(reviewer, "08-evidence-explorer");
  await open(reviewer, `/runs/${runs.head}?tab=coverage`);
  await reviewer.getByText("Execution unconfirmed").waitFor();
  await shot(reviewer, "09-coverage");
  await open(reviewer, `/runs/${runs.head}?tab=pipelines`);
  await reviewer.getByText("In progress").waitFor();
});
await step("legacy prototype and classic bookmarks redirect", async () => {
  await open(reviewer, `/runs/${runs.head}?view=Agent%20Studio`);
  assert.match(reviewer.url(), /tab=agents/);
  await open(reviewer, `/?run=${runs.head}&case=${sqlCase.sql}#observation-0`);
  await reviewer.waitForURL(/\/cases\//);
});
await step("audit job trace shows four recorded stages", async () => {
  await open(reviewer, `/runs/${runs.head}?tab=jobs`);
  await reviewer.locator("table a.mono").first().click();
  await reviewer.getByText("Rédacteur-ASVS").first().waitFor();
  await reviewer.locator(".trace-card").last().waitFor();
  assert.equal(await reviewer.locator(".stepper > .stage-done").count(), 4);
  assert.deepEqual(await axe(reviewer, "job"), []);
  await shot(reviewer, "10-audit-job-trace");
});
await step("reviewer can cancel a queued job (versioned)", async () => {
  await open(reviewer, `/runs/${runs.public}?tab=jobs`);
  await reviewer.locator("table a.mono").first().click();
  await reviewer.getByRole("button", { name: "Cancel job" }).click();
  await reviewer.locator(".page-meta").getByText("Cancelled").waitFor();
});
await step("Agent Studio separates inventory from receipts", async () => {
  await open(reviewer, `/agents?run=${runs.head}`);
  await reviewer.getByRole("heading", { name: "Tool inventory" }).waitFor();
  await reviewer.getByRole("heading", { name: "Course runtime" }).waitFor();
  assert.deepEqual(
    await axe(reviewer, "agents"),
    [],
    JSON.stringify(a11y.at(-1)),
  );
  await shot(reviewer, "11-agent-studio");
});
await step("overview launches a real audit from Agent Studio", async () => {
  await open(reviewer, "/");
  const nav = reviewer.getByRole("navigation", {
    name: "Workspace navigation",
  });
  await nav.getByText("Tools", { exact: true }).click();
  await nav.getByRole("link", { name: "Agent Studio", exact: true }).click();
  await reviewer.waitForURL(/\/agents$/);
  await reviewer.getByLabel("Scan", { exact: true }).selectOption(runs.older);
  const form = reviewer.getByRole("form", { name: "Start an audit job" });
  await form.getByRole("button", { name: "Run agents", exact: true }).click();
  await reviewer.waitForURL(/\/jobs\/[a-f0-9]{32}$/);
  const job = new URL(reviewer.url()).pathname.split("/").at(-1);
  const result = await getJson(
    reviewer,
    `/api/workspace/${runs.older}/audit-jobs/${job}`,
  );
  assert.equal(result.status, "queued");
  assert.equal(result.profile, "admitted_evidence");
  assert.equal(result.inference, "offline");
});
await step("existing audit opens without sending another job", async () => {
  await open(reviewer, `/agents?run=${runs.head}`);
  let submissions = 0;
  const count = (req) => {
    if (req.method() === "POST" && req.url().endsWith("/audit-jobs"))
      submissions++;
  };
  reviewer.on("request", count);
  try {
    await reviewer
      .getByRole("button", { name: "Open completed audit" })
      .click();
    await reviewer.waitForURL(/\/jobs\/[a-f0-9]{32}$/);
    await reviewer.locator(".job-page .trace-card").last().waitFor();
    assert.equal(await reviewer.locator(".job-page .trace-card").count(), 4);
    assert.equal(submissions, 0);
  } finally {
    reviewer.off("request", count);
  }
});
await step("intelligence catalog search", async () => {
  await open(reviewer, "/intelligence?kind=weaknesses&q=CWE-89");
  await reviewer.getByRole("button", { name: "CWE-89", exact: true }).click();
  await reviewer.getByText("Related Attack patterns").waitFor();
  assert.deepEqual(await axe(reviewer, "intelligence"), []);
  await shot(reviewer, "12-intelligence");
});
await step("dependency inventory and not-published state", async () => {
  await open(reviewer, `/dependencies?run=${runs.head}`);
  await reviewer.getByText("pkg:pypi/urllib3@1.26.5").first().waitFor();
  await reviewer.getByRole("button", { name: "Advisories" }).click();
  await reviewer.getByRole("rowheader", { name: /CVE-2020-1234/ }).waitFor();
  await shot(reviewer, "13-dependencies");
  await open(reviewer, `/dependencies?run=${runs.public}`);
  await reviewer
    .getByText("This is unknown, not clean", { exact: false })
    .waitFor();
});
await step(
  "integrations distinguish job outcomes from fixture-only profiles",
  async () => {
    await open(reviewer, `/integrations?run=${runs.head}`);
    await reviewer
      .locator("table")
      .getByText("Operator profile only")
      .first()
      .waitFor();
    await reviewer
      .locator("table")
      .getByText("Interface unspecified")
      .waitFor();
    await shot(reviewer, "14-integrations");
  },
);
await step("policy shows unavailable, never an invented approval", async () => {
  await open(reviewer, `/policy?run=${runs.head}`);
  await reviewer.getByText("No policy evaluation recorded").waitFor();
  await shot(reviewer, "15-release-policy");
});
await step("reports export through authorized routes", async () => {
  await open(reviewer, `/reports?run=${runs.head}`);
  const sarif = await reviewer.request.get(
    `${creds.base}/report.sarif?run=${runs.head}`,
  );
  assert.equal(sarif.status(), 200);
  assert.ok(Array.isArray((await sarif.json()).runs));
  const md = await reviewer.request.get(
    `${creds.base}/report.md?run=${runs.head}`,
  );
  assert.equal(md.status(), 200);
  await shot(reviewer, "16-reports-asvs");
});
await step(
  "remaining pages render their data and honest empty states",
  async () => {
    for (const [path, text, name] of [
      [
        "/repositories",
        "example/payments-service".split("/")[0],
        "17-repositories",
      ],
      ["/scans", "Pull request #42 scan", "18-scans"],
      ["/activity", "Assigned to dev-reviewer", "19-activity"],
      ["/pull-requests", "No pull request admissions", "20-pull-requests"],
      ["/research", "Archived scanner union", "21-research"],
      ["/settings", "Repository scope", "22-settings"],
    ]) {
      await open(reviewer, path);
      await reviewer.getByText(text).first().waitFor();
      const bad = await axe(reviewer, path);
      assert.deepEqual(bad, [], path);
      await shot(reviewer, name);
    }
  },
);
await step("unknown run is a concealed 404", async () => {
  await open(reviewer, "/runs/ffffffffffffffffffffffff");
  await reviewer
    .getByText("does not exist or is outside your repository scope")
    .waitFor();
});
await step("client error states for 401, 503 and timeout", async () => {
  await reviewer.route("**/api/workspace/activity/all**", (r) =>
    r.fulfill({ status: 401, body: "Access denied" }),
  );
  await open(reviewer, "/activity");
  await reviewer.getByText("Sign-in required").waitFor();
  await reviewer.unroute("**/api/workspace/activity/all**");
  await reviewer.route("**/api/catalog/sources", (r) =>
    r.fulfill({
      status: 503,
      contentType: "application/json",
      body: '{"detail":"Catalog snapshot unavailable or invalid"}',
    }),
  );
  await open(reviewer, "/intelligence");
  await reviewer.getByText("Catalog unavailable").waitFor();
  await reviewer.unroute("**/api/catalog/sources");
  await reviewer.route("**/api/workspace/pr-reviews/list**", (r) =>
    r.abort("timedout"),
  );
  await open(reviewer, "/pull-requests");
  await reviewer.getByText("No response").waitFor();
  await reviewer.unroute("**/api/workspace/pr-reviews/list**");
});
assert.deepEqual(reviewer.errors, [], "uncaught page errors");
await reviewer.context().close();

console.log("Viewer, scoped and empty accounts");
await step("viewer reads evidence but cannot write", async () => {
  const p = await session("dev-viewer");
  await open(p, room(runs.head, sqlCase.sql));
  await p.getByText("Read-only access").waitFor();
  assert.equal(
    await p.getByRole("button", { name: "Record decision" }).count(),
    0,
  );
  await open(p, `/runs/${runs.head}`);
  assert.equal(
    await p.getByRole("link", { name: "Report a finding" }).count(),
    0,
  );
  const denied = await p.request.post(
    `${creds.base}/api/workspace/${runs.head}/${sqlCase.sql}/notes`,
    {
      data: { kind: "comment", text: "should fail", expected_version: 0 },
    },
  );
  assert.equal(denied.status(), 403);
  await open(p, room(runs.head, sqlCase.sql));
  await shot(p, "23-viewer-read-only");
  await p.context().close();
});
await step("repository scope isolation hides other repositories", async () => {
  const p = await session("dev-scoped");
  await open(p, `/runs/${runs.public}`);
  await p
    .getByText("does not exist or is outside your repository scope")
    .waitFor();
  await open(p, "/inbox");
  const repos = await p
    .locator(".inbox-table tbody .repo-cell")
    .allInnerTexts();
  assert.ok(
    repos.length && repos.every((r) => r === "example/payments-service"),
    repos.join(","),
  );
  await p.context().close();
});
await step("empty scope shows empty states, not errors", async () => {
  const p = await session("dev-empty");
  await open(p, "/inbox");
  await p.getByText("No investigations match").waitFor();
  await open(p, "/settings");
  await p.getByRole("heading", { name: "dev-empty" }).waitFor();
  await shot(p, "24-empty-scope");
  await p.context().close();
});
await step("unauthenticated API calls are rejected", async () => {
  const p = await session(null);
  const r = await p.request.get(`${creds.base}/api/runs`);
  assert.equal(r.status(), 401);
  await p.context().close();
});

console.log("Responsive layouts");
for (const [w, h] of [
  [1024, 768],
  [390, 844],
]) {
  await step(`room, inbox and scan at ${w}px`, async () => {
    const p = await session("dev-reviewer", w, h);
    await open(p, room(runs.head, sqlCase.sql));
    await p.getByText("Bytes verified at this revision").waitFor();
    await noHorizontalScroll(p);
    assert.deepEqual(await axe(p, `room-${w}`), []);
    await shot(p, `25-room-${w}`);
    await open(p, "/inbox");
    await p.locator(".inbox-table").waitFor();
    await noHorizontalScroll(p);
    await shot(p, `26-inbox-${w}`);
    await open(p, `/runs/${runs.head}`);
    await noHorizontalScroll(p);
    if (w < 900) {
      await p.getByRole("button", { name: "Open menu" }).click();
      await p
        .getByRole("navigation", { name: "Full workspace navigation" })
        .getByText("Agent Studio")
        .waitFor();
      await shot(p, `27-navigation-${w}`);
    }
    await open(p, `/agents?run=${runs.head}`);
    await p.locator(".trace-card").last().waitFor();
    await noHorizontalScroll(p);
    await p.context().close();
  });
}

await step(
  "switch themes and keep all browser requests same-origin",
  async () => {
    const p = await session("dev-reviewer");
    const offOrigin = [];
    p.on("request", (request) => {
      if (new URL(request.url()).origin !== new URL(creds.base).origin)
        offOrigin.push(new URL(request.url()).origin);
    });
    await open(p, "/");
    await p.getByRole("button", { name: "Switch to light theme" }).click();
    await p.getByRole("button", { name: "Switch to dark theme" }).click();
    await p.getByRole("button", { name: "Switch to light theme" }).waitFor();
    await p.reload();
    await p.getByRole("button", { name: "Switch to light theme" }).waitFor();
    assert.deepEqual(await axe(p, "overview-dark"), []);
    assert.deepEqual(offOrigin, []);
    await p.context().close();
  },
);
await browser.close();
const failed = results.filter((r) => !r.ok);
const minor = a11y.flatMap((x) =>
  x.violations
    .filter((v) => v.impact !== "serious" && v.impact !== "critical")
    .map((v) => `${x.label}: ${v.id} (${v.impact})`),
);
console.log(
  `\n${results.length - failed.length}/${results.length} steps passed`,
);
if (minor.length)
  console.log(
    "Moderate/minor axe findings:\n  " + [...new Set(minor)].join("\n  "),
  );
process.exit(failed.length ? 1 : 0);
