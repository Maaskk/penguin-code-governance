#!/usr/bin/env bash
set -eu
# Invoke from the Actions workspace with base/ and head/ checkouts.
mkdir -p input
docker build -q -f base/app/Dockerfile.scanners -t penguin-scanners base/app
for side in base head; do
  options=(--rm --network none --memory=3g --cpus=2 --pids-limit=256 --cap-drop=ALL --security-opt=no-new-privileges
    -v "$PWD/$side:/src:ro" -v "$PWD/base/app/rules.yml:/policy.yml:ro")
  for tool in semgrep bandit; do
    dest="input/$side-$tool.sarif"
    if [[ "$tool" == semgrep ]]; then
      cmd=(semgrep scan --metrics=off --disable-version-check --no-git-ignore --config /policy.yml --strict --sarif .)
    else
      cmd=(bandit -r . --ini /dev/null --exit-zero -f sarif)
    fi
    if ! timeout 240 docker run "${options[@]}" penguin-scanners "${cmd[@]}" > "$dest"; then
      rm -f "$dest"
    fi
  done
done
