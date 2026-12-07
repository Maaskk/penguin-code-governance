const assert = require('node:assert/strict');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

async function run() {
  const url = new URL(process.env.REVIEW_TEST_URL);
  assert.equal(url.hostname,'127.0.0.1');
  const browser = await chromium.launch({executablePath:process.env.CHROME_BIN,headless:true});
  try {
    const session = username => browser.newContext({viewport:{width:1440,height:1000},
      httpCredentials:{username,password:process.env.FIXTURE_PASSWORD}});
    const context = await session('fixture-reviewer');
    const page = await context.newPage();
    const errors=[];
    context.on('page',p=>p.on('pageerror',error=>errors.push(error.message)));
    page.on('pageerror',error=>errors.push(error.message));
    await page.goto(url.href);
    await page.locator('#queue .entry').first().waitFor();
    await page.locator('#global-inbox > summary').click();
    await page.getByRole('button',{name:'Search inbox',exact:true}).click();
    await page.locator('#global-rows a').first().waitFor();
    await page.locator('#studio > summary').click();
    if(process.env.REVIEW_TEST_ENGINE_MODULE){
      await page.getByRole('heading',{name:'archived-engine-browser · v1'}).waitFor();
      await page.locator('#executions .role-result').first().locator('summary').click();
      await page.locator('#executions').getByText('archive_ingestion',{exact:true}).waitFor();
      await page.locator('#delivery > summary').click();
      await page.getByText('failure',{exact:true}).waitFor();
      await page.locator('#executions a.entry').first().click();
      await page.locator('#room').getByText('Linked by exact scanner observation identity',{exact:true}).waitFor({state:'attached'});
    } else {
      await page.getByText('No engine execution receipts have been ingested for this revision.').waitFor();
    }
    await page.keyboard.press('Control+k');
    await page.locator('#lookup').fill('digest');
    await page.locator('#lookup').press('ArrowDown');
    assert.equal(await page.locator('#matches a:focus').count(),1);
    await page.keyboard.press('Escape');
    await page.getByLabel('Assigned to me in this scan').check();
    await page.getByText('No investigations match this view.').waitFor();
    await page.getByLabel('Assigned to me in this scan').uncheck();
    await page.getByLabel('Search investigations').fill('no matching fixture');
    await page.getByText('No investigations match this view.').waitFor();
    await page.getByLabel('Search investigations').fill('');
    await page.locator('#queue .entry').first().press('Enter');
    await page.locator('#room article').first().waitFor();
    await page.getByRole('button',{name:'Focus evidence',exact:true}).click();
    assert.equal(await page.locator('#inspector').isVisible(),false);
    await page.getByRole('button',{name:'Restore review panels',exact:true}).click();
    await page.locator('#explorer summary').click();
    await page.getByLabel('Filter observations').fill('pmd');
    await page.locator('#observations a').first().click();
    await page.locator('article summary').filter({hasText:'Source at reported revision'}).first().click();
    await page.getByText('Verified source unavailable for this observation.').waitFor();
    if(process.env.WORKSPACE_SCREENSHOT){
      await page.evaluate(()=>window.scrollTo(0,0));
      await page.screenshot({path:process.env.WORKSPACE_SCREENSHOT});
    }
    const stale = await context.newPage();
    await stale.goto(page.url());
    for(const p of [page,stale]){
      await p.getByText('Record decision',{exact:true}).first().click();
      await p.getByLabel('Rationale').fill('Disposable fixture review');
    }
    await page.getByRole('button',{name:'Record decision'}).click();
    await page.getByText('decision · v1',{exact:true}).waitFor();
    await stale.getByRole('button',{name:'Record decision'}).click();
    await stale.getByRole('link',{name:'Reload investigation'}).waitFor();
    await page.getByRole('button',{name:'Submit finding'}).click();
    await page.getByLabel('Title',{exact:true}).fill('Disposable manual report');
    await page.getByLabel('Evidence and description').fill('Unverified fixture observation.');
    const tokens=[];
    await page.route('**/api/workspace/*/reports',async route=>{
      tokens.push(route.request().headers()['idempotency-key']);
      if(tokens.length===1){
        const saved=await route.fetch();
        assert.equal(saved.status(),201);
        await route.abort('connectionreset');
      } else await route.continue();
    });
    await page.getByRole('button',{name:'Submit report'}).click();
    await page.locator('#submit-error').filter({hasText:/./}).waitFor();
    await page.getByRole('button',{name:'Submit report'}).click();
    await page.locator('#room h2').filter({hasText:'Disposable manual report'}).waitFor();
    assert.equal(tokens.length,2);
    assert.ok(tokens[0]);
    assert.equal(tokens[0],tokens[1]);
    const workspace=await(await page.request.get(url.origin+'/api/workspace/'+url.searchParams.get('run'))).json();
    assert.equal(workspace.investigations.filter(i=>i.title==='Disposable manual report').length,1);
    await page.locator('summary').filter({hasText:'Add to discussion'}).click();
    await page.getByLabel('Type',{exact:true}).selectOption('evidence_request');
    await page.getByLabel('Message',{exact:true}).fill('Please verify this fixture.');
    await page.getByRole('button',{name:'Add to discussion'}).click();
    await page.getByText('evidence request · v2',{exact:true}).waitFor();
    await page.locator('summary').filter({hasText:'Respond to request v2'}).click();
    await page.getByLabel('Evidence response',{exact:true}).fill('Source review provided in the investigation.');
    await page.getByRole('button',{name:'Respond to request v2'}).click();
    await page.getByText('evidence response · v3',{exact:true}).waitFor();
    await page.locator('#activity > summary').click();
    await page.locator('#activity-events').getByText('Source review provided in the investigation.',{exact:true}).waitFor();
    await page.reload();
    await page.getByText('Please verify this fixture.',{exact:true}).waitFor();
    await page.setViewportSize({width:390,height:800});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    for(const user of ['fixture-viewer','fixture-empty']){
      const p=await (await session(user)).newPage();
      await p.goto(url.href);
      if(user==='fixture-empty') await p.getByText(/No scans available/).waitFor();
      else await p.getByText(/Named reviewer access is required/).waitFor();
      assert.equal(await p.locator('#intake').isVisible(),false);
    }
    assert.deepEqual(errors,[]);
    console.log('PASS: keyboard navigation, search, concurrent decision conflict, intake, persisted evidence request, mobile width, viewer and empty scopes.');
  } finally {await browser.close();}
}
run().catch(error=>{console.error(error);process.exitCode=1;});

