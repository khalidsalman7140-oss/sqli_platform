#!/bin/sh
# No background service magic. Integration runner starts and stops owned services.
set -eu
cd "$(dirname "$0")/.."
python3 -m venv .venv
.venv/bin/pip install --no-input -r requirements-integration.txt
.venv/bin/playwright install chromium
exec .venv/bin/python tests/integration_run.py
