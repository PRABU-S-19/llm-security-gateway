#!/usr/bin/env bash
# Share the demo chatbot from this laptop for an interview, through a Cloudflare quick tunnel.
#   bash scripts/tunnel_demo.sh interviewer@company.com [another@company.com ...]
# Needs: the gateway running on :8080 (and Ollama, Redis, Postgres), cloudflared 2026.9.2+.
#
# What the visitor gets: a temporary https://<random>.trycloudflare.com link. Before the page
# opens, Cloudflare emails a one-time PIN to one of the addresses given here; nobody else gets in.
# A separate copy of the chatbot runs on :8091 with the public settings:
#   - the "gateway off" switch is disabled (every message goes through the gateway)
#   - 6 messages a minute per visitor address (read from Cloudflare's CF-Connecting-IP header)
# Ctrl+C stops both; the link stops working at once.
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || { echo "usage: $0 email [email ...]   (who may open the demo)"; exit 2; }
for m in "$@"; do
  [[ "$m" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || { echo "not an email address: $m"; exit 2; }
done
command -v cloudflared >/dev/null || { echo "cloudflared is not installed (see docs/HOSTING.md)"; exit 1; }
curl -fsS -o /dev/null http://127.0.0.1:8080/health || { echo "start the gateway first (port 8080)"; exit 1; }

PORT=8091
if curl -s -o /dev/null http://127.0.0.1:$PORT/; then
  echo "port $PORT is already in use: is another tunnel_demo.sh still running? Stop it first (Ctrl+C)."; exit 1
fi
export UV_PROJECT_ENVIRONMENT=${UV_PROJECT_ENVIRONMENT:-$HOME/.venvs/lsg}
DEMO_ALLOW_BYPASS=false DEMO_RATE_PER_MINUTE_PER_IP=6 DEMO_CLIENT_IP_HEADER=cf-connecting-ip \
  ~/.local/bin/uv run uvicorn demo_app.server:app --host 127.0.0.1 --port $PORT --log-level warning &
DEMO_PID=$!
trap 'kill $DEMO_PID 2>/dev/null; echo; echo "tunnel and public demo stopped"' EXIT
for _ in $(seq 30); do curl -fs -o /dev/null http://127.0.0.1:$PORT/api/config && break; sleep 1; done
kill -0 $DEMO_PID 2>/dev/null && curl -fs -o /dev/null http://127.0.0.1:$PORT/api/config \
  || { echo "the demo chatbot did not start; not opening the tunnel"; exit 1; }

args=()
for m in "$@"; do args+=(--allowed-mail "$m"); done
echo "Public demo on :$PORT for: $*"
echo "Share the https://....trycloudflare.com link printed below. Ctrl+C to stop."
cloudflared tunnel --no-autoupdate --url http://127.0.0.1:$PORT "${args[@]}"
