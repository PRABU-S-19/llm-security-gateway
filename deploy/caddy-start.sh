#!/bin/sh
# Hash the demo password (bcrypt) at start, so only the hash is in Caddy's configuration.
set -eu
: "${SITE_HOST:?}" "${DEMO_USER:?}" "${DEMO_PASSWORD:?}"
DEMO_PASSWORD_HASH=$(caddy hash-password --plaintext "$DEMO_PASSWORD")
export DEMO_PASSWORD_HASH
unset DEMO_PASSWORD
exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
