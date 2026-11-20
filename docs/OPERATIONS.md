# Operations and deployment

## Components

| Component | Runtime | State |
|---|---|---|
| TLS edge | Nginx or Apache | Operator configuration and certificates |
| Agent | Python 3.12, FastAPI, Uvicorn, HTTPX, scikit-learn, NumPy, SciPy, joblib | Private SQLite outbox, original model |
| Central | Python 3.12, FastAPI, Uvicorn, Pydantic, HTTPX, Cryptography | Persistent SQLite, single worker |
| Console | HTML, CSS, JS, SSE | Owner session cookie |
| Telegram | Official HTTPS Bot API | Persistent delivery jobs and polling cursor |
| Assistant | Read-only SQL retrieval; optional OpenAI Responses API | No provider key in browser |

Start with START_AR.md. `deploy/secrets.env.example` describes central settings, `deploy/agent.env.example` describes the proxy. Do not source untrusted env files in a shell. Set up one token, outbox and port per agent. Use the site server's own TLS edge. Restrict 8100 and the application port to loopback. No CDN deployment is verified. Do not replace existing vhosts blindly. Test redirects, uploads, authentication, route coverage and the fallback configuration before migrating.

## Evidence semantics

- `sql_injection`: original detector crosses 0.55; not a successful compromise.
- `access_denied`: five observed 401/403 responses in one minute, grouped by IP and registered endpoint; not a verified login attempt or person identity.
- `origin_failure` / `origin_recovered`: transitions inferred from observed requests, not continuous synthetic availability checks.
- `agent_offline` / `agent_online`: heartbeat transitions for previously seen agents; never-connected agents remain unknown.
- `inspection_issue`: heartbeat counters increased; coalesced per site/minute. A platform that is itself completely down cannot notify you; use an independent uptime service.

The `/api/openapi` route is owner-only. Sessions, CSRF checks and agent bearer tokens are distinct. Passwords, raw values, headers and arbitrary logs are not sent upstream for analysis. The owner can optionally disclose event IPs to Telegram. Consider retention and your applicable privacy rules. Disable HTTP client debug/trace logging. Monitor disk space, delivery counters and the agent outbox. `deploy/backup.py` provides a consistent SQLite backup; store off-host and verify restoration. For upgrades stop writers before offline copying and take a backup first. Newly introduced central tables are initialized at startup; existing alerts migrate without Telegram replay.

## Telegram and assistant

Use one dedicated bot and one instance (polling and webhook cannot coexist). Restrict recipients to private numeric user IDs. Choose notification types and UTC digest time. Telegram delivery is bounded/retried, not exactly-once: ambiguous remote acknowledgements can cause duplicates. The queue may be dropped when turning off IP sharing or rotating a token, and full or exhausted delivery is surfaced in worker status. Test through the owner's UI only after onboarding a recipient. Cryptography encrypts the optional write-only token at rest; keep its separate Fernet key in server secrets. Losing the key requires reconfiguring the token. Rotate leaked tokens via BotFather. `OPENAI_API_KEY` plus `OPENAI_MODEL` enable an optional external interpretation of aggregate counts and the user's question; don't put sensitive data in questions. `store:false` does not override provider account policy. Facts and provider interpretation are returned separately. The assistant has no filesystem access or execution/write tool, cannot retrieve external application logs and never claims it has inspected a server. It is not a general-purpose autonomous agent.

## Verification and limitations

Install `requirements-integration.txt`, run `playwright install chromium --with-deps`, install `nginx apache2 openssl`, then run `python -m pytest tests/test_platform.py tests/test_monitor.py tests/test_operations.py` and `python tests/integration_run.py` on a private Linux test host. Do not expose the test site. The latter uses real local TLS, browser and edge processes. Provider contract tests explicitly replace network transport; do not confuse them with Telegram or OpenAI account acceptance. Not validated: Render deployment, systemd reboot, Docker build, physical device browsers, staging of a specific production site, load/HA, external provider latency or delivery. Render persistent disk and one worker are required for this configuration.

## Official references

- [Telegram Bot API](https://core.telegram.org/bots/api)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [NGINX Proxy Module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)
- [Apache mod_proxy](https://httpd.apache.org/docs/current/mod/mod_proxy.html)
- [Render persistent disks](https://render.com/docs/disks)
- [OpenAI Responses API](https://platform.openai.com/docs/api-reference/responses/create)
