import os, sqlite3, hashlib, secrets, ipaddress, json
from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


@contextmanager
def connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=15000")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    try:
        with c:
            yield c
    finally:
        c.close()


def client_ip(peer, xff, trusted):
    try:
        current = ipaddress.ip_address(peer)
    except ValueError:
        return "0.0.0.0"
    nets = [ipaddress.ip_network(x.strip()) for x in trusted.split(",") if x.strip()]

    def ok(ip):
        return any(ip in n for n in nets)

    if not ok(current):
        return str(current)
    parts = xff.split(",") if xff else []
    if len(parts) > 16:
        return str(current)
    try:
        chain = [ipaddress.ip_address(x.strip()) for x in parts]
    except ValueError:
        return str(current)
    for ip in reversed(chain):
        if not ok(current):
            break
        current = ip
    return str(current)


class SizeLimit:
    def __init__(self, app, limit=65536):
        self.app = app
        self.limit = limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        from starlette.responses import JSONResponse

        chunks = []
        size = 0
        while True:
            m = await receive()
            if m["type"] == "http.disconnect":
                return
            size += len(m.get("body", b""))
            if size > self.limit:
                return await JSONResponse({"detail": "body too large"}, 413)(
                    scope, receive, send
                )
            chunks.append(m.get("body", b""))
            if not m.get("more_body"):
                break
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {
                    "type": "http.request",
                    "body": b"".join(chunks),
                    "more_body": False,
                }
            return await receive()

        await self.app(scope, replay, send)
