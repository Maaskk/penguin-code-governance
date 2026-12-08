const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright");
async function run() {
  const base = new URL(process.env.REVIEW_TEST_URL);
  assert.equal(base.hostname, "127.0.0.1");
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.CHROME_BIN,
  });
  try {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      httpCredentials: {
        username: "fixture-reviewer",
        password: process.env.FIXTURE_PASSWORD,
      },
    });
    const page = await context.newPage(),
      errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(new URL("/workspace/app/", base).href);
    const first = page
      .locator(".rows a")
      .filter({ hasText: "OWASP-Benchmark" })
      .first();
    await first.waitFor();
    await page.keyboard.press("Control+k");
    await page.getByRole("dialog").waitFor();
    await page.keyboard.press("Escape");
    await first.click();
    await page
      .getByText("Verified source unavailable", { exact: false })
      .waitFor();
    const axe = fs.readFileSync(
      path.resolve(__dirname, "../frontend/node_modules/axe-core/axe.min.js"),
      "utf8",
    );
    await page.evaluate(axe);
    const violations = await page.evaluate(async () =>
      (
        await window.axe.run(document, {
          runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21aa"] },
        })
      ).violations.map((x) => x.id),
    );
    assert.deepEqual(violations, []);
    for (const [width, height] of [
      [1440, 900],
      [1024, 768],
      [390, 844],
    ]) {
      await page.setViewportSize({ width, height });
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      );
      if (process.env.REACT_SCREENSHOTS) {
        fs.mkdirSync(process.env.REACT_SCREENSHOTS, { recursive: true });
        await page.screenshot({
          path: path.join(
            process.env.REACT_SCREENSHOTS,
            "room-" + width + ".png",
          ),
        });
      }
    }
    const second = await context.newPage();
    await second.goto(page.url());
    await second.getByLabel("Reason").fill("Retained concurrent draft");
    await page
      .getByLabel("Reason")
      .fill("Fixture reviewer considered the archived scanner record.");
    await page.getByRole("button", { name: "Save decision" }).click();
    await page.getByText("Saved", { exact: true }).waitFor();
    await second.getByRole("button", { name: "Save decision" }).click();
    await second.getByText(/409 · Investigation changed/).waitFor();
    assert.equal(
      await second.getByLabel("Reason").inputValue(),
      "Retained concurrent draft",
    );
    await page.reload();
    await page
      .getByText(/v\d+ · decision/)
      .first()
      .waitFor();
    const runUrl = new URL(
      "/workspace/app/runs/" + base.searchParams.get("run"),
      base,
    );
    if (process.env.REVIEW_TEST_ENGINE_MODULE) {
      await page.goto(runUrl.href + "?view=Agent%20Studio");
      await page
        .getByRole("heading", { name: "archived-engine-browser · v1" })
        .waitFor();
      await page.getByText("A1 · Scanner coverage").click();
      await page
        .getByText(/archive_ingestion/)
        .first()
        .waitFor();
      await page.goto(runUrl.href + "?view=Pipelines");
      await page.getByText("failure", { exact: true }).waitFor();
    }
    await page.goto(runUrl.href + "?view=Research");
    await page
      .getByRole("rowheader", { name: "union_with_configuration" })
      .first()
      .waitFor();
    await page.goto(runUrl.href + "?view=Evidence");
    await page.getByLabel("Filter observations").fill("no-matching-record");
    await page.getByText("No matching observations.").waitFor();
    await page.goto(
      new URL("/workspace/app/runs/" + process.env.VERIFIED_FIXTURE_RUN, base)
        .href,
    );
    await page
      .getByRole("link", { name: /Authored exact-source browser fixture/ })
      .click();
    await page.locator(".monaco-editor").waitFor();
    if (process.env.REACT_SCREENSHOTS) {
      for (const [width, height] of [[1440, 900], [1024, 768], [390, 844]]) {
        await page.setViewportSize({ width, height });
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
        await page.screenshot({path: path.join(process.env.REACT_SCREENSHOTS, "verified-room-" + width + ".png")});
      }
    }
    await page.getByText("Plain text excerpt").click();
    await page.locator("details[open] pre").waitFor();
    await page.goto(runUrl.href + "?view=Submit%20report");
    await page
      .getByLabel("Title", { exact: true })
      .fill("React retry-safe test report");
    await page
      .getByLabel("Description")
      .fill("Authored local integration test.");
    const tokens = [];
    await page.route("**/api/workspace/*/reports", async (route) => {
      tokens.push(route.request().headers()["idempotency-key"]);
      if (tokens.length === 1) {
        const result = await route.fetch();
        assert.equal(result.status(), 201);
        await route.abort("connectionreset");
      } else await route.continue();
    });
    await page
      .getByRole("button", { name: "Submit report", exact: true })
      .last()
      .click();
    await page.getByRole("status").filter({ hasText: /fetch/i }).waitFor();
    await page
      .getByRole("button", { name: "Submit report", exact: true })
      .last()
      .click();
    await page
      .getByRole("heading", { name: "React retry-safe test report" })
      .waitFor();
    assert.equal(tokens.length, 2);
    assert.equal(tokens[0], tokens[1]);
    const denied = await browser.newContext({
      httpCredentials: {
        username: "fixture-empty",
        password: process.env.FIXTURE_PASSWORD,
      },
    });
    const restricted = await denied.newPage();
    await restricted.goto(runUrl.href + "?view=Research");
    await restricted.getByText(/404 · Unknown scan/).waitFor();
    await restricted.goto(new URL("/workspace/app/repositories", base).href);
    await restricted.getByText("No matching repositories.").waitFor();
    await denied.close();
    assert.deepEqual(errors, []);
    console.log(
      "PASS React inbox, palette, deep link, unavailable source, saved decision, conflict draft, history, three viewports and investigation axe checks.",
    );
  } finally {
    await browser.close();
  }
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
