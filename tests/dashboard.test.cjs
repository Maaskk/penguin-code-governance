const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { JSDOM } = require('jsdom');
const template = fs.readFileSync('app/review.html', 'utf8');
const sample = JSON.parse(fs.readFileSync('demo/report.json', 'utf8'));
function load(report = sample) {
  const payload = JSON.stringify(report).replace(/</g, '\\u003c');
  return new JSDOM(template.replace('REPORT_PAYLOAD', payload), { runScripts: 'dangerously' }).window;
}
function filter(w, id, value) {
  const select = w.document.getElementById(id);
  select.value = value; select.dispatchEvent(new w.Event('change'));
}
const rows = w => [...w.document.querySelectorAll('.finding')];
const detail = w => w.document.getElementById('detail');
test('PR #5 sample shows disagreement and preserves each original evidence record', () => {
  const w = load(); assert.equal(rows(w).length, 3);
  assert.equal(detail(w).querySelectorAll('article').length, 2);
  assert.match(detail(w).textContent, /scanner severities differ/);
  for (const r of sample.findings.slice(0, 2)) {
    for (const value of [r.file, r.rule, r.message, r.severity, r.state, String(r.line)]) assert.ok(detail(w).textContent.includes(value));
  }
  filter(w, 'severity', 'error'); assert.equal(rows(w).length, 1);
  assert.equal(detail(w).querySelectorAll('article').length, 2);
  w.close();
});
test('single scanner, selection retention, and empty filter recovery', () => {
  const w = load(); rows(w)[1].click();
  assert.equal(detail(w).querySelectorAll('article').length, 1);
  assert.match(detail(w).textContent, /demo.config/);
  filter(w, 'state', 'Existing'); assert.match(detail(w).textContent, /demo.config/);
  filter(w, 'severity', 'error'); assert.equal(rows(w).length, 0);
  assert.equal(detail(w).querySelectorAll('article').length, 0);
  assert.match(w.document.getElementById('rows').textContent, /No findings match/);
  w.document.querySelector('#rows button').click(); assert.equal(rows(w).length, 3);
  assert.equal(w.document.activeElement.id, 'state'); w.close();
});
test('both filters match the same evidence and preserve rule-family separation', () => {
  const a = {...sample.findings[0], state:'Existing'};
  const b = {...sample.findings[1], state:'New'};
  const w = load({...sample, findings:[a,b], reviews:[{file:a.file,line:a.line,family:'one',evidence:[a,b]}, {file:a.file,line:a.line,family:'two',evidence:[a]}]});
  assert.equal(rows(w).length, 2);
  filter(w, 'state', 'Existing'); filter(w, 'severity', 'error'); assert.equal(rows(w).length, 0); w.close();
});
test('empty, malformed, incomplete, unknown severity, and hostile text', () => {
  let w = load({...sample, findings:[], tools:{Bandit:'incomplete'}});
  assert.match(w.document.body.textContent, /No findings in this report/);
  assert.match(w.document.getElementById('summary').textContent, /Bandit · incomplete/); w.close();
  w = load({findings:null}); assert.equal(w.document.getElementById('state').disabled, true);
  assert.match(w.document.body.textContent, /Report unavailable/); w.close();
  const message = '</script><img src=x onerror="window.compromised=true">';
  w = load({...sample, findings:[{...sample.findings[0],severity:'critical', message}]});
  filter(w, 'severity', 'critical'); assert.equal(rows(w).length, 1);
  assert.ok(detail(w).textContent.includes(message)); assert.equal(w.document.querySelector('img'), null);
  assert.equal(w.compromised, undefined); w.close();
});
test('keyboard controls expose native semantics and accessible labels', () => {
  const w = load();
  for (const id of ['state','severity']) assert.ok(w.document.querySelector(`label[for="${id}"]`));
  for (const button of rows(w)) {
    assert.equal(button.type, 'button'); assert.equal(button.getAttribute('aria-controls'), 'detail');
    button.focus(); assert.equal(w.document.activeElement, button);
  }
  assert.equal(w.document.querySelectorAll('.finding[aria-pressed="true"]').length, 1);
  assert.ok(w.document.querySelector('#count[role="status"]')); w.close();
});
test('search, scanner filter, disagreement mode, sorting and overview use report data', () => {
  const w = load();
  assert.deepEqual([...w.document.querySelectorAll('.metric strong')].map(n => n.textContent), ['3','1','2','1']);
  filter(w, 'scanner', 'CodeQL'); assert.equal(rows(w).length, 1);
  assert.equal(detail(w).querySelectorAll('article').length, 2);
  filter(w, 'severity', 'warning'); assert.equal(rows(w).length, 0);
  w.document.querySelector('#rows button').click();
  const search = w.document.getElementById('search');
  search.value = 'DEMO.CONFIG'; search.dispatchEvent(new w.Event('input'));
  assert.equal(rows(w).length, 1); assert.match(detail(w).textContent, /Settings.java/);
  search.value = ''; search.dispatchEvent(new w.Event('input'));
  filter(w, 'sort', 'file'); assert.match(rows(w)[0].textContent, /Invoice.java/);
  filter(w, 'sort', 'priority'); assert.match(rows(w)[0].textContent, /Receipt.java/);
  w.document.getElementById('conflicts').click(); assert.equal(rows(w).length, 1);
  assert.match(detail(w).textContent, /scanner severities differ/); w.close();
});

test('live review connects the selected evidence to agent advice, decisions and export', async () => {
  const finding = sample.findings[0];
  const w = load({...sample, run_id: 'run42', reviews: [{
    id: 'f7', file: finding.file, line: finding.line, evidence: [finding], priority: 'warning'
  }]});
  const calls = [];
  w.fetch = async (url, options) => {
    calls.push({url, options});
    return {ok: true, json: async () => ({question: 'Verify the digest purpose?', trace: [{agent:'Déduplicateur',tool:'read_rules',result:['B324']}]})};
  };
  const button = [...detail(w).querySelectorAll('button')].find(b => b.textContent.includes('Ask the local'));
  await button.onclick();
  assert.match(detail(w).textContent, /Verify the digest purpose/);
  assert.match(detail(w).querySelector('details ol').textContent, /Déduplicateurread_rules/);
  const form = detail(w).querySelector('form');
  form.querySelector('input').value = 'Needs verification';
  await form.onsubmit({preventDefault() {}});
  assert.deepEqual(calls.map(c => c.url), ['/api/runs/run42/findings/f7/assist','/api/runs/run42/findings/f7/decision']);
  assert.equal(JSON.parse(calls[1].options.body).reason,'Needs verification');
  assert.ok(w.document.querySelector('a[href="/report.md?run=run42"]'));
  w.close();
});
