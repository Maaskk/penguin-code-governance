// Actual browser acceptance against a private disposable loopback workspace.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const stage=name=>console.log('R3_BROWSER_STAGE:'+name);
stage('module_load');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const base=new URL(process.env.R3_BROWSER_URL);
assert.equal(base.protocol,'http:');
assert.equal(base.hostname,'127.0.0.1');
const fixture=JSON.parse(fs.readFileSync(process.env.R3_BROWSER_FIXTURE,'utf8'));

async function run(){
  stage('browser_launch');
  const browser=await chromium.launch({headless:true,
    executablePath:process.env.CHROME_BIN || undefined,
    args:['--disable-background-networking','--disable-sync','--no-first-run']});
  const errors=[],blocked=[];
  let requests=0;
  async function session(user){
    const context=await browser.newContext({viewport:{width:1440,height:1000},
      serviceWorkers:'block',httpCredentials:{username:user,password:process.env.FIXTURE_PASSWORD}});
    await context.route('**/*',async route=>{
      const req=route.request();
      if(new URL(req.url()).origin!==base.origin || req.method()!=='GET'){
        blocked.push(req.method());await route.abort();return;
      }
      if(new URL(req.url()).pathname.endsWith('/product-reviews'))requests++;
      await route.continue();
    });
    const page=await context.newPage();
    page.on('pageerror',()=>errors.push('pageerror'));
    page.setDefaultTimeout(15000);
    return {context,page};
  }
  const result={status:'verified_r3_browser',browser:await browser.version(),roles:{}};
  async function field(card,label){
    return card.locator('dt').filter({hasText:new RegExp('^'+label+'$')}).locator('+ dd').textContent();
  }
  try{
    for(const [role,fixtureRole] of Object.entries(fixture)){
      const {context,page}=await session('fixture-viewer');
      try{
        const url=new URL('/workspace?run='+encodeURIComponent(fixtureRole.key),base);
        stage(role+'_page_load');
        const before=requests;
        await page.goto(url.href,{waitUntil:'domcontentloaded'});
        await page.locator('#receipts > details').filter({has:page.getByText('Dependency intelligence · A3 / A4',{exact:true})}).waitFor({state:'attached'});
        assert.equal(requests,before,'Intelligence must be lazy loaded');
        await page.locator('#delivery > summary').click();
        const panel=page.locator('#receipts > details').filter({has:page.getByText('Dependency intelligence · A3 / A4',{exact:true})});
        stage(role+'_lazy_receipts');
        await panel.locator(':scope > summary').click();
        await panel.getByText('Receipt '+fixtureRole.latest.slice(0,12)+' · 10 dependency cases',{exact:true}).waitFor();
        const sections=panel.locator(':scope > div > details');
        assert.equal(await sections.count(),2,'Legacy v1 has no R3 cases; both v2 generations must appear');
        assert.equal(await requests,before+1);
        const latest=sections.nth(0),historical=sections.nth(1);
        assert.equal(await latest.locator(':scope > summary').textContent(),'Receipt '+fixtureRole.latest.slice(0,12)+' · 10 dependency cases');
        assert.equal(await historical.locator(':scope > summary').textContent(),'Receipt '+fixtureRole.exact.slice(0,12)+' · 10 dependency cases');
        await latest.locator(':scope > summary').click();
        assert.equal(await latest.locator('article').count(),10);
        stage(role+'_current_evidence');
        let matches=0,unknown=0,recovered=0;
        for(const card of await latest.locator('article').all()){
          assert.equal(await field(card,'Assessment'),'verified assessment');
          assert.equal(await field(card,'Range evidence'),'affected range match');
          assert.equal(await field(card,'Human decision'),'Not supplied by this receipt');
          recovered+=Number(await field(card,'Archive-proven absent withdrawal'));
          assert.equal(await field(card,'Unavailable archive records'),'0');
          for(const line of await card.getByText(/^Source evidence:/).allTextContents()){
            const m=line.match(/^Source evidence: (.+) · (\d+)$/);
            assert.ok(m);
            if(m[1]==='unknown')unknown+=Number(m[2]);
            if(m[1]==='affected range match')matches+=Number(m[2]);
          }
        }
        assert.deepEqual([matches,unknown,recovered],[18,22,20]);
        stage(role+'_historical_evidence');
        await historical.locator(':scope > summary').click();
        for(const card of await historical.locator('article').all()){
          assert.equal(await field(card,'Range evidence'),'unknown');
          assert.equal(await card.getByText('Archive-proven absent withdrawal',{exact:true}).count(),0);
        }
        assert.equal(await page.locator('#intake').isVisible(),false);
        assert.equal(await panel.getByText('Evidence assessments are not exploitability verdicts. Human review remains required.',{exact:true}).isVisible(),true);
        stage(role+'_linked_investigations');
        const links=latest.getByRole('link',{name:'Open linked scanner investigation'});
        const count=await links.count();
        if(count){
          const link=links.first(),href=new URL(await link.getAttribute('href'),base);
          assert.equal(href.origin,base.origin);
          assert.equal(href.searchParams.get('run'),fixtureRole.key);
          assert.ok(href.searchParams.get('case'));
          await link.click();
          await page.waitForURL(href.href);
          await page.locator('#queue a[aria-current=true]').waitFor();
        }
        await page.goto(url.href);
        await page.locator('#receipts > details').filter({has:page.getByText('Dependency intelligence · A3 / A4',{exact:true})}).waitFor({state:'attached'});
        await page.locator('#delivery > summary').click();
        await page.getByText('Dependency intelligence · A3 / A4',{exact:true}).click();
        await page.getByText('Receipt '+fixtureRole.latest.slice(0,12)+' · 10 dependency cases',{exact:true}).click();
        stage(role+'_mobile_layout');
        await page.setViewportSize({width:390,height:844});
        assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'Mobile document overflow');
        if(role==='introduced'){
          await page.getByText('Receipt '+fixtureRole.latest.slice(0,12)+' · 10 dependency cases',{exact:true}).scrollIntoViewIfNeeded();
          await page.screenshot({path:process.env.R3_BROWSER_SCREENSHOT});
        }
        result.roles[role]={cases:10,range_matches:matches,unknown_sources:unknown,
          recovered_withdrawals:recovered,historical_cases:10,viewer_read_only:true,
          lazy_load:true,mobile_width:true,linked_cases:count};
      }finally{await context.close();}
    }
    stage('cross_scope');
    const {context,page}=await session('fixture-other');
    try{
      await page.goto(new URL('/workspace?run='+fixture.introduced.key,base).href);
      await page.getByText(/No scans available|Record unavailable/).first().waitFor();
      assert.equal(await page.getByText('Dependency intelligence · A3 / A4',{exact:true}).count(),0);
    }finally{await context.close();}
    stage('final_browser_checks');
    assert.deepEqual(errors,[]);
    assert.deepEqual(blocked,[]);
    result.cross_scope_denied=true;result.page_errors=0;result.blocked_requests=0;
    console.log(JSON.stringify(result));
  }finally{await browser.close();}
}
run().catch(e=>{console.error(e);process.exitCode=1;});
