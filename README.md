# Khaled Sentinel 3 · Security Operations

Owner and intellectual property holder: **Engineer Khaled Salman**. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.

## Local start (Ubuntu 24.04 / WSL Ubuntu 24.04)

```sh
sudo apt update && sudo apt install -y python3 python3-venv ca-certificates unzip
unzip Khaled_Sentinel_v3.zip && cd sqli_platform
sh run-local.sh
```

Open `http://127.0.0.1:8000`. The terminal shows the local owner password. The real example site is `http://127.0.0.1:8100/login`; press Ctrl+C to stop. Use `sh run-local.sh --check` for a non-invasive forwarding and inference smoke check. Do not expose the workshop to a network.

## Production

Deploy the root `render.yaml` using a private Git repository with a persistent disk. Set a unique `ADMIN_PASSWORD` (16+ characters). The central service does not include the ML model in its requirements. In **Sites**, register a site and copy its one-time token. On the site server run `sudo sh deploy/install-agent.sh`, edit `/etc/khaled-sentinel/agent.env`, and enable `khaled-agent`. Route traffic through the loopback agent with the Nginx or Apache example. Verify benign traffic and confirm coverage before migrating production. Full steps: `docs/START_AR.md` and `docs/OPERATIONS.md`.

## Scope

Real, read-only SQL-injection detection plus bounded response and heartbeat observations; no blocking, exploit execution, remote shell or automatic file edits. The assistant retrieves protected events and optionally requests AI interpretation of aggregates. Telegram uses a private allowlist and is disabled until configured. Provider responses and cloud deployment require independent account-level acceptance; contract tests are not proof of external delivery.

`monitor/` contains production modules. `app/`, root training scripts, `data/` and historical reports support academic reproducibility; they are not web deployment entry points. `legacy_deployment/` is historical, not an installation path.

Final acceptance record: `docs/ACCEPTANCE.md`.
