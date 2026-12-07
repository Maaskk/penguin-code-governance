#!/usr/bin/env bash
# Usage: bash benchmark/full_snapshot.sh PINNED_GIT_CHECKOUT EMPTY_OUTPUT
set -euo pipefail
project=$(cd "$(dirname "$0")/.." && pwd)
pin=cf1a3e951c25e07dee587d5d6f5474f22f81928c
out=${2:?supply a new output directory}
mkdir "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
git -C "${1:?supply a checkout containing the pinned commit}" archive "$pin" | tar xf - -C "$work"
chmod 755 "$work"
opts=(--pull=never --rm --network none --cpus 1 --memory 1100m --pids-limit 160 --cap-drop ALL --security-opt no-new-privileges -v "$work:/src:ro")
timeout 360 docker run "${opts[@]}" -v "$project/app/rules.yml:/policy.yml:ro" semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8 semgrep scan --metrics=off --disable-version-check --config /policy.yml --sarif /src 2>"$out/semgrep.log" | gzip -nc > "$out/head-semgrep.sarif.gz"
timeout 360 docker run "${opts[@]}" -e JAVA_OPTS=-Xmx700m -v "$project/benchmark/pmd.xml:/policy.xml:ro" pmdcode/pmd@sha256:bafb2fb0fd8754e4fd197aea46265ad623fd4fb2341aa788144f64edfbe3d30e check -d /src -R /policy.xml -f sarif --no-progress --no-cache --no-fail-on-violation 2>"$out/pmd.log" | gzip -nc > "$out/head-pmd.sarif.gz"
java -Xmx600m "$project/app/java/ConfigDigest.java" "$work" src/main/resources > "$out/bindings.tsv" 2>"$out/analysis.log"
python3 "$project/benchmark/configuration_eval.py" "$work" "$out" > "$out/metrics.json"
python3 "$project/benchmark/configuration_pairs.py" > "$out/pairs.json"
