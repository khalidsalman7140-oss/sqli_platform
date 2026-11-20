#!/usr/bin/env sh
set -eu
umask 077
exec python -m uvicorn monitor.central:app --host 0.0.0.0 --port "${PORT:-8000}" --workers 1 --no-proxy-headers --no-access-log
