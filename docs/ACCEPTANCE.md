# Release acceptance — 3.0

## Passed

- 92 pytest cases: baseline model and platform, proxy security, owner authorization, redaction, migration-compatible operations APIs and provider transport contracts.
- 60 real local checks: Linux origin, gateway, Nginx, Apache, loopback TLS, Chromium desktop and mobile viewport, SQL alerts, operational outage evidence, Arabic retrieval, restart/replay and session controls. See `reports/integration/results.json`.
- Fresh venv install via `sh run-local.sh --check`, original model inference on a benign HTTP request, and orderly shutdown. See `reports/v3-local-install.log`.
- Standalone central ZIP extracted and booted; `/health` returned OK and anonymous portrait request returned 401. This used locally installed dependencies, not a Render deployment.
- Original model and normalizer match the previous release byte-for-byte. Numbered archives restore the full file set exactly.

## Not verified / remaining

- Public Telegram and OpenAI account acceptance; tests replace provider transport. Configure credentials and test explicitly during deployment. No egress messages were sent in the test suite.
- Production Render deployment, actual site migration, systemd activation after host reboot, Docker build, physical mobile devices, and performance/HA certification.
- External app logs, arbitrary file inspection, approved patch application, remote execution, generic Telegram AI conversations, individual contributor portrait upload and multi-role user accounts are not implemented. Telegram exposes a read-only daily report. The owner can edit founder metadata and choose whether to show the supplied owner portrait.
- Assistant retrieval supports time windows, site and event IDs plus source rankings; not arbitrary natural-language query planning. Optional provider analysis receives aggregates, not records. The assistant cannot establish who owned an IP or why a particular feature drove a model result.

## Fixes and known constraints

The one-command workshop avoids divergent shell environments and prepares the local site token automatically. Browser assertions were updated for the new console. Request-validation errors no longer reflect potentially secret values. TLS receipt, UI updates, masked evidence and clean outbox replay were retested. Starlette TestClient emits a deprecation warning about its HTTPX adapter; it does not fail the suite. Past iteration logs in `reports/` are historical. A route-level origin failure does not imply complete site outage. Distribution and privacy requirements are described in `OPERATIONS.md`.
