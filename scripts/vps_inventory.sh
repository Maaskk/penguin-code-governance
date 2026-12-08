#!/usr/bin/env bash
# Read-only inventory of the operator's existing VPS. Never installs or starts services.
set -euo pipefail
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "Usage: bash scripts/vps_inventory.sh [user@]host [ssh-port]" >&2
    exit 2
fi
target="$1"
port="${2:-22}"
if [[ ! "$target" =~ ^[A-Za-z0-9_.-]+(@[A-Za-z0-9_.-]+)?$ ]] || [[ "$target" == -* ]] || [[ ! "$port" =~ ^[0-9]{1,5}$ ]] || [ "$((10#$port))" -lt 1 ] || [ "$((10#$port))" -gt 65535 ]; then
    echo "Invalid SSH destination" >&2
    exit 2
fi
ssh -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -p "$port" "$target" bash -s <<'REMOTE'
set -u
export LC_ALL=C
echo '=== VPS resources ==='
date -u
uname -sm
command -v nproc >/dev/null && nproc
command -v free >/dev/null && free -h
df -h /
echo '=== Host Ollama service ==='
if command -v systemctl >/dev/null; then
    systemctl is-active ollama 2>/dev/null || true
fi
if command -v ollama >/dev/null; then
    ollama --version 2>&1 || true
    OLLAMA_HOST=127.0.0.1:11434 ollama list 2>&1 || true
else
    echo 'No host Ollama CLI (container deployment still possible).'
fi
echo '=== Relevant local listeners ==='
if command -v ss >/dev/null; then
    ss -lnt | awk 'NR==1 || $4 ~ /:(11434|18793|8080|8000)$/'
fi
echo '=== Docker containers (running and stopped) ==='
if ! command -v docker >/dev/null; then
    echo 'Docker unavailable'; exit 0
fi
if ! docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'; then
    echo 'Docker unavailable to this account; no privilege escalation attempted.'
    exit 0
fi
echo '=== Compose projects ==='
docker compose ls --all 2>/dev/null || true
echo '=== Running Ollama containers ==='
docker ps --format '{{.ID}} {{.Image}} {{.Names}}' | while read -r id image name; do
    case "$image" in
        ollama/ollama|ollama/ollama:*|ollama/ollama@*|docker.io/ollama/ollama:*)
            echo "Container: $name ($image)"
            docker inspect --format 'Memory limit bytes: {{.HostConfig.Memory}}; CPUs (nano): {{.HostConfig.NanoCpus}}' "$id" || true
            docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id" | awk -F= '$1=="OLLAMA_NO_CLOUD" {if ($2=="1" || $2=="true") print "OLLAMA_NO_CLOUD=enabled"; else print "OLLAMA_NO_CLOUD=not confirmed"; found=1} END {if (!found) print "OLLAMA_NO_CLOUD=not explicitly set in container environment"}'
            docker exec "$id" ollama --version 2>&1 || true
            docker exec -e OLLAMA_HOST=127.0.0.1:11434 "$id" ollama list 2>&1 || true
            ;;
    esac
done
echo '=== Report service loopback status ==='
if command -v curl >/dev/null; then
    curl --noproxy '*' -sS --max-time 5 -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:18793/ || true
fi
echo '=== Inventory complete: no generation, pull, restart, or deployment ==='
REMOTE
