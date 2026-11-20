#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
PYTHON=${PYTHON:-python3}
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info[:2]==(3,12) else "Python 3.12 is required. Set PYTHON=python3.12 or use Ubuntu 24.04 WSL.")'
[ -x .venv/bin/python ] || "$PYTHON" -m venv .venv
if ! cmp -s requirements.txt .venv/sentinel-requirements || ! cmp -s requirements-agent.txt .venv/sentinel-agent-requirements; then
 .venv/bin/python -m pip install --no-input -r requirements-agent.txt
 cp requirements.txt .venv/sentinel-requirements
 cp requirements-agent.txt .venv/sentinel-agent-requirements
fi
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
exec .venv/bin/python deploy/local.py "$@"
