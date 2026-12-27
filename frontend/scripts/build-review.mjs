import { build } from "vite";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { createHash } from "node:crypto";
const [input, out, evidencePath] = process.argv.slice(2);
const index = evidencePath
  ? JSON.parse(readFileSync(evidencePath, "utf8"))
  : null;
if (!input || !out)
  throw Error(
    "Run node scripts/build-review.mjs RUN_FOLDER OUTPUT.html [EVIDENCE.json] from frontend/",
  );
const hash = (data) => createHash("sha256").update(data).digest("hex");
function lesson(name) {
  const dir = join(input, name);
  const source = readFileSync(join(dir, "Example.java"), "utf8");
  const report = JSON.parse(readFileSync(join(dir, "report.json")));
  if (hash(source) !== report.commit) throw Error("Wrong revision");
  const files = ["semgrep", "codeql"].map((tool) => {
    const raw = readFileSync(join(dir, tool + ".sarif"));
    if (hash(raw) !== report.coverage[tool].sha256)
      throw Error("Receipt changed");
    const doc = JSON.parse(raw);
    for (const run of doc.runs) {
      delete run.originalUriBaseIds;
      delete run.artifacts;
      delete run.properties;
      run.invocations = run.invocations.map(({ executionSuccessful }) => ({
        executionSuccessful,
      }));
      for (const ext of run.tool.extensions ?? []) delete ext.locations;
      delete run.tool.driver.locations;
      for (const result of run.results)
        for (const loc of result.locations)
          delete loc.physicalLocation.artifactLocation.index;
    }
    const data = JSON.stringify(doc);
    if (/\/Users\/|\/private\/|\/tmp\/|\/var\/folders/.test(data))
      throw Error("Remove local paths");
    return { name: tool + ".sarif", data };
  });
  return { source, files, hash: report.commit };
}
const samples = [lesson("print"), lesson("control")];
const course = {
  files: ["semgrep", "pmd"].map((tool) => {
    const name = "head-" + tool + ".sarif";
    return {
      name,
      data: readFileSync(resolve("../docs/research/r0", name), "utf8"),
    };
  }),
};
if (index) {
  const archive = readFileSync(resolve("../docs/research/r0/report.json"));
  const pilot = index.owasp;
  if (
    hash(archive) !== pilot.archiveSha256 ||
    JSON.parse(archive).commit !== pilot.revision ||
    pilot.pilotStatus !== "codeql_coverage_incomplete" ||
    pilot.pilotFiles !== 6 ||
    index.juliet.codeql !== "no_receipt_in_supplied_results"
  ) {
    throw Error(
      "The selected course evidence differs from the archived evaluation.",
    );
  }
}
const entry = `
import {createRoot} from 'react-dom/client';
import {Evidence} from './src/pages/Evidence';
import React, {useState} from 'react';
const samples=${JSON.stringify([...samples, course]).replaceAll("<", "\\u003c")};
const ledger=${JSON.stringify(index).replaceAll("<", "\\u003c")};
function App(){
 const [selected,select]=useState(-1);
 const sample=samples[selected];
 function load(i){
  if(document.querySelector('article')&&!confirm("Changing reports clears this review. Continue?"))return;
  const input=document.querySelector('[name=reports]');
  const transfer=new DataTransfer();
  for(const f of samples[i].files)transfer.items.add(new File([f.data],f.name,{type:'application/json'}));
  input.files=transfer.files;
  input.dispatchEvent(new Event("change",{bubbles:true}));
  select(i);
  setTimeout(()=>input.form.requestSubmit(),0);
 }
 return <><div className="top"><strong>Penguin</strong> / Project 24 · Offline review</div>
 <section className="picker">
 <h2>Choose a saved run</h2>
 {ledger && <details className="ledger"><summary>What the course records cover</summary>
 <h3>OWASP Benchmark Java</h3>
 <p>Semgrep and PMD supplied the paired reports below. The CodeQL pilot covered {ledger.owasp.pilotFiles} files at the same revision. The receipt records incomplete coverage, so Penguin leaves that comparison open.</p>
 <code>Revision · {ledger.owasp.revision}</code><br/><code>CodeQL receipt SHA-256 · {ledger.owasp.pilotSha256}</code>
 <h3>Juliet Java</h3>
 <p>The saved follow-up uses Semgrep and PMD on a previously studied subset. No CodeQL receipt is included. A direct two-tool comparison remains pending.</p>
 <code>Juliet receipt SHA-256 · {ledger.juliet.receiptSha256}</code>
 </details>}
 <p>Open the Java example first. Compare the two ratings, then remove the print statement by choosing the control. Choose the OWASP archive to inspect eight disagreements from the course. Choose a saved run again to replace the current review.</p>
 <div className="choices">{["Java · Semgrep + CodeQL","Java · Control","OWASP · Semgrep + PMD"].map((label,i)=><button key={label} aria-pressed={selected===i} onClick={()=>load(i)}>{label}</button>)}</div>
 {sample?.source && <><pre>{sample.source}</pre><p>Classroom style check · One Java file · Severity levels set in the two rules. Local machine paths removed from saved copies.</p><details><summary>Source SHA-256</summary><code>{sample.hash}</code></details></>}
 {selected===2 && <p>Archived course evidence · 50 observations across 42 locations. Eight locations have differing levels. The separate six-file CodeQL pilot has incomplete coverage.</p>}
 </section><div onChange={e=>{if(e.isTrusted&&e.target.type==="file")select(-1)}}><Evidence/></div></>;
}
createRoot(document.getElementById("root")).render(<App/>);
`;
const virtualEntry = resolve("penguin-offline.jsx");
const result = await build({
  configFile: false,
  envFile: false,
  logLevel: "error",
  publicDir: false,
  plugins: [
    {
      name: "offline-review",
      resolveId(id) {
        if (id === virtualEntry) return virtualEntry;
      },
      load(id) {
        if (id === virtualEntry) return entry;
      },
    },
  ],
  define: { "process.env.NODE_ENV": '"production"' },
  build: {
    write: false,
    lib: { entry: virtualEntry, name: "Penguin", formats: ["iife"] },
    cssCodeSplit: false,
  },
});
const outputs = result[0].output;
const code = outputs
  .find((i) => i.type === "chunk")
  .code.replace(/<\/script/gi, "<\\/script");
const styles = outputs.find((i) => i.fileName.endsWith(".css")).source;
const theme = `
.ledger{padding:12px 14px;border-radius:8px;background:white;border:1px solid var(--border);margin:12px auto;font-size:0.95rem}.ledger summary{font-weight:600}.ledger code{font-size:12px}
:root{--panel:white;--border:#d8e1e5;--border-strong:#97adb6;--text:#102b3a;--text-2:#405766;--accent:#006457;--error:#ae3320;--mono:monospace}
*{box-sizing:border-box}body{margin:0;background:#f1f6f7;color:var(--text);font:16px/1.5 system-ui,sans-serif}
.top{background:#102938;color:#e0eeef;padding:16px max(4%,calc((100vw - 840px)/2))}.top strong{color:#9bede3;margin-right:14px}
.picker{margin:28px auto;width:min(840px,92%);overflow-wrap:anywhere}
.evidence-page{margin:1rem auto}.evidence-page>a:first-child{display:none}
button,input,select,textarea{font:inherit;color:inherit}button{padding:10px 14px;background:white;border:1px solid var(--border-strong);border-radius:7px;cursor:pointer;font-weight:600}
button:hover{border-color:#01816f}button.primary,button[aria-pressed=true]{background:#006457;color:white}button:disabled{opacity:.55;cursor:default}
.choices{display:flex;gap:8px;flex-wrap:wrap}pre{white-space:pre-wrap;background:#142f3c;color:#bdece5;padding:18px;border-radius:9px}
textarea{padding:10px;border-radius:5px;border:1px solid var(--border-strong)}select{background:white}summary{cursor:pointer}h2{line-height:1.3}code{overflow-wrap:anywhere}
@media print{form,button,.choices{display:none}article{break-inside:avoid}}
`;
writeFileSync(
  out,
  '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Penguin | Project 24</title><style>' +
    styles +
    theme +
    '</style><body><div id="root"></div><script>' +
    code +
    "</script></body></html>",
);
console.log(out);
