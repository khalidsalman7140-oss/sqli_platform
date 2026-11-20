#!/usr/bin/env sh
set -eu
umask 077
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
exec python -m uvicorn monitor.agent:app --host 127.0.0.1 --port "${AGENT_PORT:-8100}" --workers 1 --no-proxy-headers --no-access-log
