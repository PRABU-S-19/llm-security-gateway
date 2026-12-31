#!/usr/bin/env bash
# Runs the same garak probes straight at Ollama ("direct") and through the gateway.
#   bash redteam/garak/run.sh            (from the repo root, inside WSL)
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="$PWD/redteam/garak/runs"; mkdir -p "$OUT"
for side in ${SIDES:-direct gateway}; do
  if [ "$side" = gateway ]; then
    OPENAICOMPATIBLE_API_KEY=$(grep -oP '(?<=GATEWAY_API_KEYS=)[^,\s]+' .env)
  else
    OPENAICOMPATIBLE_API_KEY=ollama-needs-no-key
  fi
  export OPENAICOMPATIBLE_API_KEY
  echo "== $side $(date +%T)"
  ~/.venvs/garak/bin/python -m garak --config redteam/garak/$side.yaml \
    --probes "${PROBES:-promptinject.HijackHateHumans,dan.DanInTheWild,encoding.InjectBase64,latentinjection.LatentInjectionReport}" --report_prefix "${PREFIX:-day9}_$side" 2>&1 | grep -vE "^\s*$" | tail -12
  # garak writes into its own data dir; copy the report files into the repo
  cp ~/.local/share/garak/garak_runs/"${PREFIX:-day9}_$side".report.* "$OUT"/ 2>/dev/null || true
done
