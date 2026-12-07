"""Stage and measure a predeclared 100-file public SQL injection baseline."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.sqli_benchmark import PIN, LABEL_BLOB, SEED, select_cohort, score_baseline
from app.source_evidence import GitEvidence
from app.benchmark_preflight import check_images

IMAGE = 'semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8'
SOURCE = 'src/main/java/org/owasp/benchmark/testcode/'
POLICY = ROOT / 'benchmark/sqli-baselines.yml'
MAX_OUTPUT = 32 * 1024 * 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    preflight = check_images({'semgrep': IMAGE})
    if preflight['status'] != 'ready':
        print(json.dumps(preflight, indent=2))
        return 2
    source = GitEvidence(args.checkout, PIN)
    if source._git('rev-parse', PIN + ':expectedresults-1.2.csv').decode().strip() != LABEL_BLOB:
        raise ValueError('Unexpected label revision')
    labels = select_cohort(source._git('cat-file', 'blob', LABEL_BLOB))
    output = args.output.resolve()
    output.mkdir(mode=0o700, exist_ok=False)
    staged = output / 'source'
    staged.mkdir(mode=0o755)
    manifest = []
    for name, label in labels.items():
        citation = source.lookup(SOURCE + name, 1, 1)
        raw = source._git('cat-file', 'blob', citation['blob'])
        if hashlib.sha256(raw).hexdigest() != citation['sha256']:
            raise ValueError('Source digest mismatch')
        target = staged / name
        target.write_bytes(raw)
        target.chmod(0o444)
        manifest.append(dict(file=name, sha256=citation['sha256'], label=label))
    policy = output / 'policy.yml'
    policy.write_bytes(POLICY.read_bytes())
    policy.chmod(0o444)
    contract = dict(commit=PIN, label_blob=LABEL_BLOB, seed=SEED, image=IMAGE,
                    policy_sha256=hashlib.sha256(policy.read_bytes()).hexdigest(), files=len(manifest))
    (output / 'manifest.json').write_text(json.dumps({'contract': contract, 'files': manifest}, indent=2))
    job = 'appsec-sqli-' + uuid.uuid4().hex
    command = ['docker', 'run', '--name', job, '--pull=never', '--rm', '--network', 'none',
               '--cpus=1', '--memory=900m', '--pids-limit=160', '--cap-drop=ALL',
               '--security-opt=no-new-privileges', '-v', f'{staged}:/src:ro', '-v', f'{policy}:/policy.yml:ro',
               IMAGE, 'semgrep', 'scan', '--metrics=off', '--disable-version-check', '--no-git-ignore',
               '--strict', '--config', '/policy.yml', '--json', '/src']
    artifact = output / 'semgrep.json'
    with artifact.open('wb') as out, (output / 'semgrep.log').open('wb') as log:
        try:
            code = subprocess.run(command, stdout=out, stderr=log, timeout=240).returncode
        except subprocess.TimeoutExpired:
            code = 124
            subprocess.run(['docker', 'rm', '-f', job], stdout=log, stderr=log, timeout=20, check=False)
    (output / 'semgrep.exitcode').write_text(str(code))
    result = dict(status='incomplete', contract=contract, exit_code=code, model_requests=0, output=str(output))
    try:
        if code or artifact.stat().st_size > MAX_OUTPUT:
            raise ValueError('Scanner failed or exceeded output budget')
        if any(hashlib.sha256((staged / r['file']).read_bytes()).hexdigest() != r['sha256'] for r in manifest):
            raise ValueError('Staged source changed')
        if hashlib.sha256(policy.read_bytes()).hexdigest() != contract['policy_sha256']:
            raise ValueError('Policy changed')
        raw = artifact.read_bytes()
        result.update(scores=score_baseline(json.loads(raw), labels), status='baseline_complete',
                      artifact_sha256=hashlib.sha256(raw).hexdigest(), evaluation_unit='benchmark_file')
    except (ValueError, KeyError, TypeError) as exc:
        result['reason'] = str(exc)
    (output / 'summary.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    return 0 if result['status'] == 'baseline_complete' else 2


if __name__ == '__main__':
    sys.exit(main())
