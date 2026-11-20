"""Authenticated single-owner control plane. Never loads models or accepts raw inputs."""

import os, json, time, secrets, hashlib, asyncio, sqlite3, threading
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from datetime import datetime, timezone, timedelta
from uuid import UUID
from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.responses import FileResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict, IPvAnyAddress
from monitor.common import connect, digest, utc, SizeLimit
from monitor import operations
from contextlib import suppress

ROOT = Path(__file__).resolve().parents[1]
DB = os.getenv("CENTRAL_DB", str(ROOT / "runtime/central.db"))
SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"


def db():
    return connect(DB)


def audit(c, action, target):
    c.execute(
        "INSERT INTO audit(at,action,target) VALUES(?,?,?)",
        (utc(), action, str(target)[:100]),
    )


def init():
    if len(os.environ.get("ADMIN_PASSWORD", "")) < 16:
        raise RuntimeError("ADMIN_PASSWORD must be at least 16 characters")
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS accounts(name TEXT PRIMARY KEY,salt TEXT NOT NULL,hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,csrf TEXT NOT NULL,expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS sites(id TEXT PRIMARY KEY,name TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,token_hash TEXT UNIQUE NOT NULL,last_seen TEXT,stats TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY,site_id TEXT NOT NULL,received_at TEXT NOT NULL,event TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'new');
        CREATE INDEX IF NOT EXISTS alerts_site ON alerts(site_id,received_at);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL);
        """)
        # Password environment is authoritative on startup; changing it revokes sessions.
        name = os.getenv("ADMIN_USER", "khaled")
        old = c.execute("SELECT * FROM accounts WHERE name=?", (name,)).fetchone()
        password = os.environ["ADMIN_PASSWORD"]
        valid = old and secrets.compare_digest(
            old["hash"],
            hashlib.pbkdf2_hmac(
                "sha256", password.encode(), bytes.fromhex(old["salt"]), 310000
            ).hex(),
        )
        if not valid:
            salt = secrets.token_hex(16)
            h = hashlib.pbkdf2_hmac(
                "sha256", password.encode(), bytes.fromhex(salt), 310000
            ).hex()
            c.execute("DELETE FROM accounts")
            c.execute("INSERT INTO accounts VALUES(?,?,?)", (name, salt, h))
            c.execute("DELETE FROM sessions")
        c.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
        cutoff = (
            datetime.now(timezone.utc)
            - timedelta(days=int(os.getenv("RETENTION_DAYS", "30")))
        ).isoformat()
        c.execute("DELETE FROM alerts WHERE received_at < ?", (cutoff,))
        c.execute("DELETE FROM audit WHERE at < ?", (cutoff,))


@asynccontextmanager
async def lifespan(app):
    init()
    operations.initialize(db)
    worker = asyncio.create_task(operations.run_operations(db))

    async def maintenance():
        while True:
            await asyncio.sleep(3600)
            with db() as c:
                cutoff = (
                    datetime.now(timezone.utc)
                    - timedelta(days=int(os.getenv("RETENTION_DAYS", "30")))
                ).isoformat()
                c.execute("DELETE FROM alerts WHERE received_at < ?", (cutoff,))
                c.execute("DELETE FROM audit WHERE at < ?", (cutoff,))
                c.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))

    t = asyncio.create_task(maintenance())
    try:
        yield
    finally:
        t.cancel()
        worker.cancel()
        with suppress(asyncio.CancelledError):
            await t
        with suppress(asyncio.CancelledError):
            await worker


app = FastAPI(
    title="Khaled Sentinel Central API",
    version="3.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.add_middleware(SizeLimit)
from fastapi.exceptions import RequestValidationError


@app.exception_handler(RequestValidationError)
async def validation_error(request, error):
    return JSONResponse({"detail": "Invalid request parameters"}, status_code=422)


@app.middleware("http")
async def headers(req, call_next):
    r = await call_next(req)
    r.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        }
    )
    if SECURE:
        r.headers["Strict-Transport-Security"] = "max-age=31536000"
    return r


# In-memory, bounded limits. Single worker required. No forwarded headers trusted here.
buckets = OrderedDict()
lock = threading.Lock()


def rate(key, limit, seconds=60):
    now = time.monotonic()
    with lock:
        q = buckets.setdefault(key, deque())
        buckets.move_to_end(key)
        while q and q[0] < now - seconds:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(
                429, "Rate limit", headers={"Retry-After": str(seconds)}
            )
        q.append(now)
        while len(buckets) > 4096:
            buckets.popitem(last=False)


def admin(req: Request):
    with db() as c:
        s = c.execute(
            "SELECT * FROM sessions WHERE hash=? AND expires>?",
            (digest(req.cookies.get("ks_session", "")), time.time()),
        ).fetchone()
    if not s:
        raise HTTPException(401, "Login required")
    if req.method not in ("GET", "HEAD") and not secrets.compare_digest(
        req.headers.get("X-CSRF-Token", ""), s["csrf"]
    ):
        raise HTTPException(403, "CSRF token required")
    return dict(s)


def agent(req: Request):
    auth = req.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "Agent token required")
    with db() as c:
        s = c.execute(
            "SELECT * FROM sites WHERE token_hash=?", (digest(auth[7:]),)
        ).fetchone()
    if not s:
        raise HTTPException(401, "Invalid or revoked agent token")
    rate("agent:" + s["id"], int(os.getenv("AGENT_RATE_PER_MINUTE", "600")))
    return dict(s)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Strict):
    username: str = Field(max_length=80)
    password: str = Field(max_length=256)


@app.post("/api/login")
def login(p: Login, req: Request):
    rate("login:" + str(req.client.host), 10, 300)
    with db() as c:
        row = c.execute("SELECT * FROM accounts WHERE name=?", (p.username,)).fetchone()
        salt = bytes.fromhex(row["salt"]) if row else bytes(16)
        h = hashlib.pbkdf2_hmac("sha256", p.password.encode(), salt, 310000).hex()
        if not row or not secrets.compare_digest(h, row["hash"]):
            raise HTTPException(401, "Invalid credentials")
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        c.execute("DELETE FROM sessions WHERE expires<?", (time.time(),))
        c.execute(
            "INSERT INTO sessions VALUES(?,?,?)",
            (digest(token), csrf, time.time() + 28800),
        )
        audit(c, "login", "owner")
    r = JSONResponse({"csrf": csrf, "owner": "Khaled Salman"})
    r.set_cookie(
        "ks_session",
        token,
        httponly=True,
        secure=SECURE,
        samesite="strict",
        max_age=28800,
    )
    return r


@app.post("/api/logout")
def logout(req: Request, s=Depends(admin)):
    with db() as c:
        c.execute("DELETE FROM sessions WHERE hash=?", (s["hash"],))
    r = JSONResponse({"ok": True})
    r.delete_cookie("ks_session")
    return r


@app.get("/api/me")
def me(s=Depends(admin)):
    return {"csrf": s["csrf"], "owner": "Khaled Salman", "mode": "detection-only"}


class Site(Strict):
    name: str = Field(min_length=1, max_length=80, pattern=r"^[\w .-]+$")


@app.post("/api/sites")
def create_site(p: Site, s=Depends(admin)):
    sid = secrets.token_hex(8)
    token = secrets.token_urlsafe(40)
    with db() as c:
        c.execute(
            "INSERT INTO sites(id,name,token_hash) VALUES(?,?,?)",
            (sid, p.name, digest(token)),
        )
        audit(c, "create_site", sid)
    return {
        "id": sid,
        "name": p.name,
        "token": token,
        "notice": "Shown once; keep in agent environment only",
    }


@app.get("/api/sites")
def sites(s=Depends(admin)):
    with db() as c:
        rows = c.execute(
            "SELECT id,name,enabled,last_seen,stats FROM sites ORDER BY name"
        ).fetchall()
    return [dict(r, stats=json.loads(r["stats"])) for r in rows]


class Toggle(Strict):
    enabled: bool


@app.patch("/api/sites/{sid}")
def toggle(sid: str, p: Toggle, s=Depends(admin)):
    with db() as c:
        cur = c.execute("UPDATE sites SET enabled=? WHERE id=?", (int(p.enabled), sid))
        if not cur.rowcount:
            raise HTTPException(404, "Unknown site")
        audit(c, "monitoring_resume" if p.enabled else "monitoring_pause", sid)
    return {
        "ok": True,
        "enabled": p.enabled,
        "note": "Applied at next heartbeat; does not block traffic",
    }


@app.post("/api/sites/{sid}/rotate")
def rotate(sid: str, s=Depends(admin)):
    token = secrets.token_urlsafe(40)
    with db() as c:
        if not c.execute(
            "UPDATE sites SET token_hash=? WHERE id=?", (digest(token), sid)
        ).rowcount:
            raise HTTPException(404)
        audit(c, "rotate_token", sid)
    return {
        "token": token,
        "notice": "Update agent env and restart; old token revoked immediately",
    }


class Heartbeat(Strict):
    requests: int = Field(ge=0)
    analyzed: int = Field(ge=0)
    detected: int = Field(ge=0)
    skipped: int = Field(ge=0)
    errors: int = Field(ge=0)
    pending: int = Field(ge=0)
    dropped: int = Field(ge=0)
    model_version: str = Field(max_length=80)
    model_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


@app.post("/api/agent/heartbeat")
def heartbeat(p: Heartbeat, a=Depends(agent)):
    with db() as c:
        old = json.loads(
            c.execute("SELECT stats FROM sites WHERE id=?", (a["id"],)).fetchone()[0]
        )
        c.execute(
            "UPDATE sites SET last_seen=?,stats=? WHERE id=?",
            (utc(), p.model_dump_json(), a["id"]),
        )
        if p.errors > old.get("errors", 0) or p.dropped > old.get("dropped", 0):
            minute = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M")
            operations.record(
                c,
                f"health:{a['id']}:{minute}",
                a["id"],
                "inspection_issue",
                None,
                f"Agent counters: errors={p.errors}, dropped={p.dropped}",
            )
    return {"enabled": bool(a["enabled"]), "server_time": utc()}


class Alert(Strict):
    id: UUID
    occurred_at: datetime
    source_ip: IPvAnyAddress
    endpoint: str = Field(pattern=r"^/[A-Za-z0-9_./{}-]{0,160}$")
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    attack_type: Literal["SQL Injection"]
    redacted_input: Literal["[REDACTED: input values withheld at source]"]
    field: Literal["query", "form", "json"]
    score: float = Field(ge=0, le=1)
    threshold: float = Field(ge=0, le=1)
    model_version: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,80}$")
    model_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


@app.post("/api/agent/alerts")
def ingest(p: Alert, a=Depends(agent)):
    if p.score < p.threshold:
        raise HTTPException(422, "Event is not an attack prediction")
    if p.occurred_at.tzinfo is None:
        raise HTTPException(422, "Timezone required")
    if p.occurred_at > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise HTTPException(422, "Future timestamp")
    event = p.model_dump(mode="json")
    event["site_id"] = a["id"]
    with db() as c:
        old = c.execute(
            "SELECT site_id FROM alerts WHERE id=?", (str(p.id),)
        ).fetchone()
        if old and old["site_id"] != a["id"]:
            raise HTTPException(409, "ID conflict")
        c.execute(
            "INSERT OR IGNORE INTO alerts(id,site_id,received_at,event) VALUES(?,?,?,?)",
            (str(p.id), a["id"], utc(), json.dumps(event)),
        )
        if not old:
            operations.record(
                c,
                "sqli:" + str(p.id),
                a["id"],
                "sql_injection",
                str(p.source_ip),
                f"{p.method} {p.endpoint}; model {p.model_version}; score {p.score:.5f}, threshold {p.threshold:.5f}; {p.field}; raw input withheld.",
                p.occurred_at.astimezone(timezone.utc).isoformat(),
            )
    return {"accepted": True, "id": str(p.id), "duplicate": bool(old)}


class Observation(Strict):
    id: UUID
    kind: Literal["access_denied", "origin_failure", "origin_recovered"]
    source_ip: IPvAnyAddress | None = None
    status: int = Field(ge=100, le=599)
    endpoint: str = Field(pattern=r"^/[A-Za-z0-9_./{}-]{0,160}$")


@app.post("/api/agent/observations")
def observe(p: Observation, a=Depends(agent)):
    valid = (
        (p.kind == "access_denied" and p.status in (401, 403) and p.source_ip)
        or (p.kind == "origin_failure" and p.status >= 500)
        or (p.kind == "origin_recovered" and p.status < 500)
    )
    if not valid:
        raise HTTPException(422, "Status and event type do not match")
    with db() as c:
        operations.record(
            c,
            f"observation:{a['id']}:{p.id}",
            a["id"],
            p.kind,
            str(p.source_ip) if p.source_ip else None,
            f"HTTP {p.status} at {p.endpoint}; observed response, not proof of exploitation.",
        )
    return {"accepted": True}


@app.get("/api/alerts")
def alerts(
    status: Literal[
        "all", "new", "investigating", "resolved", "false_positive"
    ] = "all",
    limit: int = 100,
    s=Depends(admin),
):
    limit = max(1, min(500, limit))
    with db() as c:
        rows = c.execute(
            "SELECT * FROM alerts "
            + ("WHERE status=? " if status != "all" else "")
            + "ORDER BY received_at DESC LIMIT ?",
            ((status, limit) if status != "all" else (limit,)),
        ).fetchall()
    return [
        dict(json.loads(r["event"]), status=r["status"], received_at=r["received_at"])
        for r in rows
    ]


class Status(Strict):
    status: Literal["new", "investigating", "resolved", "false_positive"]


@app.patch("/api/alerts/{aid}")
def update_alert(aid: str, p: Status, s=Depends(admin)):
    with db() as c:
        if not c.execute(
            "UPDATE alerts SET status=? WHERE id=?", (p.status, aid)
        ).rowcount:
            raise HTTPException(404)
        audit(c, "alert_" + p.status, aid)
    return {"ok": True}


@app.get("/api/audit")
def history(s=Depends(admin)):
    with db() as c:
        return [
            dict(x) for x in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100")
        ]


@app.get("/api/export")
def export(s=Depends(admin)):
    return JSONResponse(
        {
            "exported_at": utc(),
            "alerts": alerts(limit=500, s=s),
            "sites": sites(s=s),
            "audit": history(s=s),
        },
        headers={
            "Content-Disposition": 'attachment; filename="khaled-security-report.json"'
        },
    )


@app.get("/api/stream")
async def stream(req: Request, s=Depends(admin)):
    async def events():
        old = None
        for _ in range(240):
            if await req.is_disconnected():
                break
            with db() as c:
                valid = c.execute(
                    "SELECT 1 FROM sessions WHERE hash=? AND expires>?",
                    (s["hash"], time.time()),
                ).fetchone()
                rev = c.execute(
                    "SELECT (SELECT count(*) FROM alerts),(SELECT max(id) FROM audit),(SELECT max(last_seen) FROM sites),(SELECT max(id) FROM operations_events)"
                ).fetchone()
            if not valid:
                break
            val = list(rev)
            if val != old:
                yield "event: refresh\ndata: " + json.dumps(val) + "\n\n"
                old = val
            else:
                yield ": heartbeat\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(
        events(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"}
    )


@app.get("/health")
def health():
    with db() as c:
        c.execute("SELECT 1")
    return {"status": "ok", "service": "central", "mode": "detection-only"}


@app.get("/")
def index():
    return FileResponse(ROOT / "monitor/static/index.html")


@app.get("/api/openapi", dependencies=[Depends(admin)])
def schema():
    return app.openapi()


operations.attach(app, db, admin, audit, rate, ROOT)
app.mount("/assets", StaticFiles(directory=ROOT / "monitor/static"), name="assets")
