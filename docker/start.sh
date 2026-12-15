#!/bin/sh
# Container entrypoint: apply database migrations, then start the API (which also serves the web UI).
set -eu
cd /app/backend

if [ "${SKIP_MIGRATIONS:-false}" != "true" ]; then
  echo "Applying database migrations..."
  python -m alembic upgrade head
fi

# The app is built by a factory (app.main:create_app), hence --factory.
# One worker: background jobs and in-memory rate limits belong to a single process.
# --proxy-headers trusts X-Forwarded-* only from FORWARDED_ALLOW_IPS (Render: "*", its proxy is the only client).
exec python -m uvicorn app.main:create_app --factory \
  --host 0.0.0.0 --port "${PORT:-8000}" \
  --proxy-headers --forwarded-allow-ips "${FORWARDED_ALLOW_IPS:-127.0.0.1}" \
  --workers 1 --no-server-header
