#!/bin/sh
set -e
DATA_DIR="${PROXAVIUM_DATA_DIR:-/data}"
ADMIN_PORT="${PROXAVIUM_ADMIN_PORT:-81}"
FORWARDED="${PROXAVIUM_FORWARDED_ALLOW_IPS:-127.0.0.1}"
mkdir -p "$DATA_DIR"
cd /app
exec uvicorn app.main:app \
  --host 0.0.0.0 --port "$ADMIN_PORT" \
  --proxy-headers --forwarded-allow-ips "$FORWARDED" \
  --no-server-header
