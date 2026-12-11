const assert = require('node:assert/strict');
const fs = require('node:fs');
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const text = fs.readFileSync(process.argv[2], 'utf8');
const script = text.split('          script: |\n')[1].split('\n')
  .map(line => line.slice(12)).join('\n');
const execute = new AsyncFunction('github', 'context', 'core', script);
const repo = {id: 5, full_name: 'team/repo'};
const base = {sha: 'a'.repeat(40), repo};
const head = {sha: 'b'.repeat(40), repo};

async function check({mutate = () => {}, conclusion = 'success', step = 'success', expected}) {
  const pr = structuredClone({id: 66, number: 7, head, base});
  const run = {id: 8, run_attempt: 1, repository: repo, head_repository: repo, path: '.github/workflows/scan.yml',
    event: 'pull_request', status: 'completed', conclusion, workflow_id: 11, head_sha: head.sha, pull_requests: [pr]};
  const current = structuredClone({...pr, state: 'open'});
  mutate(run, current);
  const writes = [];
  const github = {
    rest: {actions: {
      getWorkflow: async () => ({data: {id: 11, path: '.github/workflows/scan.yml'}}),
      listJobsForWorkflowRun: async () => ({data: {total_count: 1, jobs: [{
        run_id: 8, name: 'scan', status: 'completed', conclusion,
        steps: step ? [{name: 'Upload metadata-only status', conclusion: step}] : []
      }]}})
    }, pulls: {get: async () => ({data: current})}, issues: {
      createComment: async ({body}) => writes.push(body)
    }},
    paginate: async () => []
  };
  await execute(github, {repo: {owner: 'team', repo: 'repo'}, payload: {repository: repo, workflow_run: run}}, {});
  if (expected) {
    assert.equal(writes.length, 1);
    assert.match(writes[0], expected);
    assert.doesNotMatch(writes[0], /new alerts|scanners completed/);
  } else {
    assert.deepEqual(writes, []);
  }
}

(async () => {
  await check({expected: /reported a metadata status/});
  await check({step: 'skipped', expected: /Scan was skipped/});
  await check({step: null, expected: /No completed status step/});
  await check({conclusion: 'failure', step: 'skipped', expected: /did not finish/});
  await check({mutate: run => run.pull_requests.push(run.pull_requests[0])});
  await check({mutate: run => run.head_repository = {...repo, id: 999}});
  await check({mutate: (_, current) => current.base.sha = 'c'.repeat(40)});
  await check({mutate: (_, current) => current.head.sha = 'c'.repeat(40)});
})().catch(error => { console.error(error); process.exitCode = 1; });
