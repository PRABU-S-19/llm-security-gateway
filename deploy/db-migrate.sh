#!/bin/sh
# Runs on every `docker compose up` as the Postgres superuser: creates the gateway login role
# and applies every file in sql/ in order. Each file is safe to run again, so this is also
# how a new version upgrades the database.
set -eu
export PGHOST=postgres PGUSER=postgres PGDATABASE=gateway PGPASSWORD="$POSTGRES_PASSWORD"
psql -q -v ON_ERROR_STOP=1 -v gw_pw="$GATEWAY_DB_PASSWORD" <<'SQL'
SELECT 'CREATE ROLE gateway LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gateway')\gexec
ALTER ROLE gateway PASSWORD :'gw_pw';
SQL
for f in /sql/*.sql; do
  echo "applying $f"
  psql -q -v ON_ERROR_STOP=1 -v dash_pw="$DASHBOARD_DB_PASSWORD" -f "$f"
done
echo "database ready"
