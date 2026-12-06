#!/usr/bin/env bash
# Run from a checkout with Docker, git and Python 3.10+.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:?supply an empty output directory}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
pin=cf1a3e951c25e07dee587d5d6f5474f22f81928c
git -C "$work" init -q
git -C "$work" fetch -q --depth=1 https://github.com/OWASP-Benchmark/BenchmarkJava.git "$pin"
git -C "$work" checkout -q FETCH_HEAD -- expectedresults-1.2.csv src/main/java/org/owasp/benchmark/testcode
mkdir "$work/sample"
python3 "$repo/benchmark/evaluate.py" select "$work" "$out"
opts=(--rm --network none --cpus=1 --memory=900m --pids-limit=160 --cap-drop ALL --security-opt no-new-privileges -v "$work/sample:/src:ro")
chmod 755 "$work" "$work/sample"
docker run "${opts[@]}" -v "$repo/app/rules.yml:/policy.yml:ro" semgrep/semgrep:1.188.0 semgrep scan --metrics=off --disable-version-check --config /policy.yml --sarif /src > "$out/head-semgrep.sarif"
docker run "${opts[@]}" -v "$repo/benchmark/pmd.xml:/policy.xml:ro" -e JAVA_OPTS=-Xmx420m pmdcode/pmd:7.10.0 check -d /src -R /policy.xml -f sarif --no-progress --no-cache --no-fail-on-violation > "$out/head-pmd.sarif"
python3 "$repo/benchmark/evaluate.py" score "$work" "$out"
