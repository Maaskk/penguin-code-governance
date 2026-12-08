// Run only against a disposable review database populated with the public R0 scanner reports.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const assert = require('node:assert/strict');
(async () => {
  const url = new URL(process.env.REVIEW_TEST_URL);
  assert.equal(url.hostname, '127.0.0.1');
  const browser = await chromium.launch({executablePath: process.env.CHROME_BIN, headless: true});
  try {
    const page = await browser.newPage(process.env.FIXTURE_PASSWORD ? {
      httpCredentials:{username:'fixture-reviewer',password:process.env.FIXTURE_PASSWORD}
    } : {});
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const report = await (await page.request.get(url.origin+'/api/report')).json();
    assert.equal(report.title, 'Public development scan with intentionally absent base');
    assert.equal(report.repo, 'OWASP-Benchmark/BenchmarkJava');
    const target = report.reviews.find(r=>r.needs_review && r.family==='hash-policy');
    assert.ok(target);
    await page.goto(url.origin);
    await page.locator('#search').fill(target.file);
    await page.locator('#rows button').filter({hasText:target.evidence[0].message}).first().click();
    const details = page.locator('#detail');
    for (const [tool, level, source] of [['semgrep','error','rule_default'],['pmd','warning','sarif_default']]) {
      const card = details.locator('article').filter({has:page.getByRole('heading',{name:tool,exact:true})});
      for (const [field,value] of [['Scanner level (raw)','Omitted'],['Normalized scanner severity',level],['Severity source',source]]) {
        assert.equal(await card.locator('dt').filter({hasText:field}).locator('+ dd').textContent(),value);
      }
    }
    await details.getByLabel('Priority').selectOption('note');
    await details.getByLabel('Reason for decision').fill('Disposable browser check of independent adjudication.');
    await Promise.all([page.waitForNavigation(),page.waitForResponse(r=>r.url().endsWith('/decision') && r.status()===200),
                       details.getByRole('button',{name:'Save decision'}).click()]);
    const restored=await(await page.request.get(url.origin+'/api/report')).json();
    const saved=restored.reviews.find(r=>r.decision?.reason==='Disposable browser check of independent adjudication.');
    assert.equal(saved.adjudicated_severity,'note');
    assert.deepEqual(saved.evidence.map(e=>e.severity).sort(),['error','warning']);
    assert.equal(saved.priority,'error');
    await page.goto(url.origin);
    await page.locator('#search').fill(saved.file);
    await page.locator('#rows button').filter({hasText:saved.evidence[0].message}).first().click();
    assert.ok(await details.getByText('Reviewer-adjudicated severity: note').isVisible());
    assert.deepEqual(errors,[]);
    console.log(JSON.stringify({browser:await browser.version(), raw:[null,null], scanner:['error','warning'], suggestion:'error', reviewer:'note',pageErrors:errors.length}));
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
