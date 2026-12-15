#!/bin/bash
# PrivacyLens AI - start with Docker on macOS (double-click in Finder).
set -euo pipefail
cd "$(dirname "$0")"

echo ""
echo " PrivacyLens AI - starting with Docker"
echo " --------------------------------------"

if ! command -v docker >/dev/null 2>&1; then
  echo " Docker Desktop is required: https://www.docker.com/products/docker-desktop/"
  read -r -p " Press Enter to close..." _; exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo " Docker is installed but not running. Start Docker Desktop, then run this again."
  read -r -p " Press Enter to close..." _; exit 1
fi

if [ ! -f .env ]; then
  echo " Creating .env with random secrets..."
  rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 48; }
  umask 077
  printf 'JWT_SECRET_KEY=%s\nPOSTGRES_PASSWORD=%s\nDATA_ENCRYPTION_KEY=%s\nPL_PORT=8102\n' "$(rand)" "$(rand)" "$(rand)" > .env
fi

PL_PORT=$(grep -E '^PL_PORT=' .env | cut -d= -f2 || true)
PL_PORT=${PL_PORT:-8102}

echo " Building and starting containers (the first run takes a few minutes)..."
docker compose up -d --build

echo " Waiting for the app to become ready..."
for _ in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:${PL_PORT}/api/health/ready" >/dev/null 2>&1; then
    echo ""
    echo " PrivacyLens AI is running at http://localhost:${PL_PORT}"
    echo " Create an account, then upload a document (synthetic samples are in the samples folder)."
    echo " Stop it with:  docker compose down"
    open "http://localhost:${PL_PORT}"
    exit 0
  fi
  sleep 2
done
echo " The app did not become ready. Check: docker compose logs app"
read -r -p " Press Enter to close..." _
exit 1
