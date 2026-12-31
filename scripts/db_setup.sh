#!/usr/bin/env bash
# One-time audit-log setup. Needs the Postgres superuser, so run it yourself (asks for sudo):
#   bash scripts/db_setup.sh
# Creates a random password for the read-only dashboard role and stores it in .env.db.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! grep -q '^DASHBOARD_DATABASE_URL=' .env.db; then
  PW=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
  echo "DASHBOARD_DATABASE_URL=postgresql://lsg_dashboard:${PW}@localhost:5432/gateway" >> .env.db
fi
PW=$(grep -oP '(?<=lsg_dashboard:)[^@]+' .env.db)
# Every file in sql/ runs in order; each is safe to run again, so this script is also the upgrade.
for f in sql/*.sql; do
  echo "applying $f"
  sudo -u postgres psql -q -d gateway -v dash_pw="$PW" -f "$f"
done
echo "Audit tables ready. Checking the gateway cannot delete:"
psql "$(grep -oP '(?<=^DATABASE_URL=).*' .env.db)" -c "DELETE FROM audit.events" 2>&1 | tail -1
