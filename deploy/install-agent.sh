#!/bin/sh
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run with sudo on your Linux server'; exit 1; }
cd "$(dirname "$0")/.."
command -v python3 >/dev/null
id khaled-sentinel >/dev/null 2>&1 || useradd --system --home /opt/khaled-sentinel --shell /usr/sbin/nologin khaled-sentinel
mkdir -p /opt/khaled-sentinel /etc/khaled-sentinel /var/lib/khaled-sentinel
# tar explicit runtime list: no credentials, runtime DBs, datasets or historical reports.
tar cf - monitor/__init__.py monitor/agent.py monitor/common.py engine.py sqli_ml.py artifacts/model.joblib artifacts/metadata.json requirements.txt requirements-agent.txt deploy | (cd /opt/khaled-sentinel && tar xf -)
python3 -m venv /opt/khaled-sentinel/venv
/opt/khaled-sentinel/venv/bin/pip install --no-input -r /opt/khaled-sentinel/requirements-agent.txt
chown -R root:root /opt/khaled-sentinel
chmod -R go-w /opt/khaled-sentinel
chown khaled-sentinel:khaled-sentinel /var/lib/khaled-sentinel
chmod 700 /var/lib/khaled-sentinel
if [ ! -f /etc/khaled-sentinel/agent.env ]; then
  install -m 600 deploy/agent.env.example /etc/khaled-sentinel/agent.env
fi
install -m 644 deploy/khaled-agent.service /etc/systemd/system/khaled-agent.service
install -m 644 deploy/khaled-agent@.service /etc/systemd/system/khaled-agent@.service
systemctl daemon-reload
printf '
Installed but NOT activated. Configure /etc/khaled-sentinel/agent.env; then systemctl enable --now khaled-agent
'
