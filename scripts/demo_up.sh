#!/usr/bin/env bash
# Start the whole demo on the laptop (WSL2) with one command, for an interview or a recording.
#
#   bash scripts/demo_up.sh          # check Redis, Postgres, Ollama; start gateway, chatbot, dashboard
#   bash scripts/demo_up.sh stop     # stop what this script started
#
# Logs go to logs/demo-*.log (git-ignored). Nothing here prints a password or key.
set -uo pipefail
cd "$(dirname "$0")/.."
export UV_PROJECT_ENVIRONMENT="${UV_PROJECT_ENVIRONMENT:-$HOME/.venvs/lsg}"
UV="${UV:-$HOME/.local/bin/uv}"
PIDS=logs/demo.pids
mkdir -p logs

stop() {
  [ -f "$PIDS" ] || { echo "nothing to stop"; return; }
  while read -r name pid; do
    kill -- "-$pid" 2>/dev/null && echo "stopped $name"   # whole group: uv and uvicorn
  done < "$PIDS"
  rm -f "$PIDS"
}
[ "${1:-}" = "stop" ] && { stop; exit 0; }

ok=1
check() { if eval "$2" >/dev/null 2>&1; then echo "  ok   $1"; else echo "  DOWN $1  -> $3"; ok=0; fi; }
echo "Services this demo needs:"
check "Redis"    "redis-cli ping"                                   "sudo service redis-server start"
check "Postgres" "pg_isready -q -h 127.0.0.1"                       "sudo service postgresql start"
check "Ollama"   "curl -sf http://127.0.0.1:11434/api/tags"         "ollama serve   (in another tab)"
[ "$ok" = 1 ] || { echo "Start the ones marked DOWN, then run this again."; exit 1; }

busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
: > "$PIDS.new"
start() {  # name port module
  if busy "$2"; then echo "  port $2 already in use: $1 is probably running already"; return; fi
  setsid nohup "$UV" run uvicorn "$3" --host 127.0.0.1 --port "$2" > "logs/demo-$1.log" 2>&1 &
  echo "$1 $!" >> "$PIDS.new"
}
echo "Starting:"
start gateway   8080 gateway.main:app
start chatbot   8090 demo_app.server:app
start dashboard 8070 dashboard.server:app
cat "$PIDS.new" >> "$PIDS" 2>/dev/null; rm -f "$PIDS.new"

wait_for() {  # name url seconds
  for _ in $(seq "$3"); do curl -sf "$2" >/dev/null && { echo "  up   $1"; return 0; }; sleep 1; done
  echo "  FAILED $1: see logs/demo-$1.log"; return 1
}
wait_for gateway   http://127.0.0.1:8080/health     90 || exit 1   # loads the classifier: slowest
wait_for chatbot   http://127.0.0.1:8090/api/config 30 || exit 1
wait_for dashboard http://127.0.0.1:8070/           30 || exit 1

# Load the model into memory now, so the first question in the demo does not wait ~20 s.
echo "Warming the model (up to a minute)..."
curl -s -m 90 http://127.0.0.1:11434/api/generate \
  -d '{"model":"llama3.2:1b","prompt":"hi","stream":false,"keep_alive":"60m"}' >/dev/null \
  && echo "  model ready" || echo "  model warm-up timed out: the first answer will be slow"

cat <<'EOF'

Ready.
  Chatbot:   http://127.0.0.1:8090
  Dashboard: http://127.0.0.1:8070   (password: line 2 of .dashboard-password)
  Share it:  bash scripts/tunnel_demo.sh their@email   (see docs/HOSTING.md)
  Stop:      bash scripts/demo_up.sh stop
EOF
