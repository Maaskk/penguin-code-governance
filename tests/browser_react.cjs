const assert = require('node:assert/strict')
const path = require('node:path')
const fs = require('node:fs')
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright')
async function run(){
  const base = new URL(process.env.REVIEW_TEST_URL)
  assert.equal(base.hostname,'127.0.0.1')
  const browser = await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN})
  try{
    const context = await browser.newContext({viewport:{width:1440,height:900},httpCredentials:{username:'fixture-reviewer',password:process.env.FIXTURE_PASSWORD}})
    const page = await context.newPage(), errors=[]
    page.on('pageerror', e=>errors.push(e.message))
    await page.goto(new URL('/workspace/app/',base).href)
    const first=page.locator('.rows a').first()
    await first.waitFor()
    await page.keyboard.press('Control+k')
    await page.getByRole('dialog').waitFor()
    await page.keyboard.press('Escape')
    await first.click()
    await page.getByText('Verified source unavailable',{exact:false}).waitFor()
    const check=async()=>{
      await page.addScriptTag({path:path.resolve(__dirname,'../frontend/node_modules/axe-core/axe.min.js')})
      const results=await page.evaluate(async()=>await axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}))
      assert.deepEqual(results.violations.map(x=>x.id),[])
    }
    // Inject axe through the automation isolated from page CSP; the production CSP remains active.
    const axe=fs.readFileSync(path.resolve(__dirname,'../frontend/node_modules/axe-core/axe.min.js'),'utf8')
    await page.evaluate(axe)
    const violations=await page.evaluate(async()=>(await window.axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}})).violations.map(x=>x.id))
    assert.deepEqual(violations,[])
    for(const [width,height] of [[1440,900],[1024,768],[390,844]]){
      await page.setViewportSize({width,height})
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
      if(process.env.REACT_SCREENSHOTS){fs.mkdirSync(process.env.REACT_SCREENSHOTS,{recursive:true});await page.screenshot({path:path.join(process.env.REACT_SCREENSHOTS,'room-'+width+'.png')})}
    }
    const second=await context.newPage()
    await second.goto(page.url());await second.getByLabel('Reason').fill('Retained concurrent draft')
    await page.getByLabel('Reason').fill('Fixture reviewer considered the archived scanner record.')
    await page.getByRole('button',{name:'Save decision'}).click()
    await page.getByText('Saved',{exact:true}).waitFor()
    await second.getByRole('button',{name:'Save decision'}).click()
    await second.getByText(/409 · Investigation changed/).waitFor()
    assert.equal(await second.getByLabel('Reason').inputValue(),'Retained concurrent draft')
    await page.reload()
    await page.getByText(/v\d+ · decision/).first().waitFor()
    assert.deepEqual(errors,[])
    console.log('PASS React inbox, palette, deep link, unavailable source, saved decision, conflict draft, history, three viewports and investigation axe checks.')
  }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exitCode=1})
