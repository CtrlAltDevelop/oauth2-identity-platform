#!/usr/bin/env bash
# "Lite" run: SQLite + in-memory replay store, no Docker.
# idp :8000, orders-api :8001, demo-web :3000, demo-partner :3001 (second app for SSO/logout).
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p .dev
[ -f .dev/master.key ] || (umask 077; openssl rand -base64 32 > .dev/master.key)

export IDP_MASTER_KEY="$(cat .dev/master.key)"
export IDP_DATABASE_URL="sqlite+aiosqlite:///./lite.db"
export IDP_ISSUER="http://localhost:8000"
export IDP_PASSKEY_PROMPT=true  # offer a skippable passkey set-up after a password sign-in
export ORDERS_ISSUER="$IDP_ISSUER" ORDERS_JWKS_URL="http://localhost:8000/jwks.json"
export NOTIFY_ISSUER="$IDP_ISSUER" NOTIFY_JWKS_URL="http://localhost:8000/jwks.json"
export ORDERS_CLIENT_ID="orders-api-svc" ORDERS_TOKEN_URL="http://localhost:8000/token"
export ORDERS_NOTIFY_URL="http://localhost:8002"
[ -f .dev/orders-client.secret ] || (umask 077; openssl rand -hex 24 > .dev/orders-client.secret)
export ORDERS_CLIENT_SECRET="$(cat .dev/orders-client.secret)"

uv run python deploy/scripts/seed.py
uv run python deploy/scripts/seed_demo.py
uv run uvicorn notify_api.main:create_app --factory --port 8002 &
NOTIFY_PID=$!
uv run uvicorn orders_api.main:create_app --factory --port 8001 &
ORDERS_PID=$!
DEMO_SESSION_SECRET="$(cat .dev/master.key)" uv run uvicorn demo_web.main:create_app --factory --port 3000 &
DEMO_PID=$!
DEMO_CLIENT_ID=partner-app DEMO_REDIRECT_URI="http://localhost:3001/callback" \
  DEMO_POST_LOGOUT_REDIRECT_URI="http://localhost:3001/" DEMO_SCOPE="openid profile orders:read" \
  DEMO_SESSION_SECRET="$(cat .dev/master.key)" \
  uv run uvicorn demo_web.main:create_app --factory --port 3001 &
PARTNER_PID=$!
trap 'kill $ORDERS_PID $DEMO_PID $PARTNER_PID $NOTIFY_PID 2>/dev/null' EXIT
uv run uvicorn idp.main:create_app --factory --port 8000
