"""Per-site HTTP reverse proxy with real original-artifact ML inference and durable redacted outbox."""

import os, json, asyncio, time, uuid, ipaddress, ssl, sqlite3
from collections import OrderedDict
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool
from engine import Detector
from monitor.common import connect, utc, client_ip

ROOT = Path(__file__).resolve().parents[1]
DB = os.getenv("AGENT_DB", str(ROOT / "runtime/outbox.db"))
UP = os.getenv("UPSTREAM_URL", "http://127.0.0.1:9000").rstrip("/")
CENTRAL = os.getenv("CENTRAL_URL", "").rstrip("/")
TOKEN = os.getenv("AGENT_TOKEN", "")
TRUSTED = os.getenv("TRUSTED_PROXY_CIDRS", "")
ALLOW_HTTP = os.getenv("ALLOW_INSECURE_LOCAL", "false") == "true"
LIMIT = 65536
MAX_FIELDS = 64
MAX_CHARS = 20000
HOPS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
FIELDS = {
    x.strip().lower()
    for x in os.getenv("INSPECT_FIELDS", "username,q,search,id,comment,message").split(
        ","
    )
    if x.strip()
}
DENY = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "cookie",
    "session",
    "authorization",
    "email",
    "phone",
    "address",
    "credit",
    "card",
    "ssn",
    "otp",
    "csrf",
)
ENDPOINTS = {
    x.strip()
    for x in os.getenv("SAFE_ENDPOINTS", "/login,/search,/api/contact").split(",")
    if x.strip()
}


def db():
    return connect(DB)


def endpoint(path):
    return path if path in ENDPOINTS else "/{unregistered}"


def extract_values(query, body, ctype):
    """Only configured field names, never header values. Values exist in RAM only."""
    values = []
    visited = 0

    def add(key, v, kind):
        nonlocal visited
        visited += 1
        if visited > MAX_FIELDS:
            raise ValueError("too_many_fields")
        k = str(key).lower()
        if (
            k in FIELDS
            and not any(x in k for x in DENY)
            and isinstance(v, str)
            and v.strip()
        ):
            values.append((kind, v))

    for k, v in parse_qsl(query, keep_blank_values=True, max_num_fields=MAX_FIELDS):
        add(k, v, "query")
    if ctype == "application/x-www-form-urlencoded":
        for k, v in parse_qsl(
            body.decode("utf-8", errors="strict"),
            keep_blank_values=True,
            max_num_fields=MAX_FIELDS,
        ):
            add(k, v, "form")
    elif ctype == "application/json" and body:

        def pairs(ps):
            d = {}
            for k, v in ps:
                if k in d:
                    raise ValueError("duplicate_key")
                d[k] = v
            return d

        obj = json.loads(body, object_pairs_hook=pairs)

        def walk(o, key="", depth=0):
            if depth > 8:
                raise ValueError("deep_json")
            if isinstance(o, dict):
                for k, v in o.items():
                    if any(x in str(k).lower() for x in DENY):
                        continue
                    walk(v, k, depth + 1)
            elif isinstance(o, list):
                if len(o) > 64:
                    raise ValueError("large_array")
                for v in o:
                    walk(v, key, depth + 1)
            else:
                add(key, o, "json")

        walk(obj)
    if sum(len(v) for _, v in values) > MAX_CHARS:
        raise ValueError("too_many_characters")
    return values


def enqueue(e):
    with db() as c:
        if c.execute("SELECT count(*) FROM outbox").fetchone()[0] >= 10000:
            return False
        c.execute("INSERT OR IGNORE INTO outbox VALUES(?,?)", (e["id"], json.dumps(e)))
    return True


def initdb():
    with db() as c:
        c.execute(
            "CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,event TEXT NOT NULL)"
        )
        c.execute(
            "CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
        )
        c.execute("INSERT OR IGNORE INTO config VALUES('enabled','1')")


def validate():
    if len(TOKEN) < 32 or not CENTRAL:
        raise RuntimeError("CENTRAL_URL and AGENT_TOKEN required")
    u = urlsplit(UP)
    if (
        u.scheme not in ("http", "https")
        or not u.hostname
        or u.path not in ("", "/")
        or u.query
        or u.fragment
        or u.username
    ):
        raise RuntimeError("UPSTREAM_URL must be a fixed origin")
    c = urlsplit(CENTRAL)
    if not c.hostname or c.path not in ("", "/") or c.query or c.fragment or c.username:
        raise RuntimeError("CENTRAL_URL must be a fixed origin")
    if c.scheme != "https":
        if not (
            ALLOW_HTTP
            and c.scheme == "http"
            and c.hostname in ("127.0.0.1", "localhost", "::1")
        ):
            raise RuntimeError(
                "Central requires HTTPS; local tests may explicitly opt in"
            )
    public = os.getenv("PUBLIC_ORIGIN", "")
    if public:
        p = urlsplit(public)
        if (
            p.scheme not in ("http", "https")
            or not p.netloc
            or p.path not in ("", "/")
            or p.query
            or p.fragment
            or p.username
        ):
            raise RuntimeError("PUBLIC_ORIGIN must be an origin")
    for n in TRUSTED.split(","):
        if n.strip():
            ipaddress.ip_network(n.strip())
    for p in ENDPOINTS:
        import re

        if not re.fullmatch(r"/[A-Za-z0-9_./{}-]{0,160}", p):
            raise RuntimeError("Unsafe endpoint label")


@asynccontextmanager
async def lifespan(app):
    validate()
    initdb()
    app.state.detector = Detector(ROOT)
    with db() as c:
        app.state.enabled = (
            c.execute("SELECT value FROM config WHERE key='enabled'").fetchone()[0]
            == "1"
        )
    app.state.stats = {
        k: 0
        for k in ("requests", "analyzed", "detected", "skipped", "errors", "dropped")
    }
    app.state.sem = asyncio.Semaphore(4)
    app.state.origin_failed = False
    app.state.denials = OrderedDict()
    app.state.http = httpx.AsyncClient(
        timeout=httpx.Timeout(30, connect=5),
        follow_redirects=False,
        trust_env=False,
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
    )

    async def delivery():
        delay = 1
        last_hb = 0
        verify = ssl.create_default_context(cafile=os.getenv("CENTRAL_CA_FILE") or None)
        async with httpx.AsyncClient(
            timeout=5, trust_env=False, follow_redirects=False, verify=verify
        ) as c:
            while True:
                try:
                    with db() as sql:
                        rows = sql.execute(
                            "SELECT * FROM outbox ORDER BY rowid LIMIT 50"
                        ).fetchall()
                        pending = sql.execute("SELECT count(*) FROM outbox").fetchone()[
                            0
                        ]
                    if time.monotonic() - last_hb > float(
                        os.getenv("HEARTBEAT_SECONDS", "10")
                    ):
                        d = app.state.detector
                        h = dict(
                            app.state.stats,
                            pending=pending,
                            model_version=d.version,
                            model_sha256=d.metadata["model_sha256"],
                        )
                        r = await c.post(
                            CENTRAL + "/api/agent/heartbeat",
                            json=h,
                            headers={"Authorization": "Bearer " + TOKEN},
                        )
                        r.raise_for_status()
                        app.state.enabled = bool(r.json()["enabled"])
                        last_hb = time.monotonic()
                        with db() as sql:
                            sql.execute(
                                "UPDATE config SET value=? WHERE key='enabled'",
                                ("1" if app.state.enabled else "0",),
                            )
                    for row in rows:
                        route = (
                            "observations"
                            if "kind" in json.loads(row["event"])
                            else "alerts"
                        )
                        r = await c.post(
                            CENTRAL + "/api/agent/" + route,
                            content=row["event"],
                            headers={
                                "Authorization": "Bearer " + TOKEN,
                                "Content-Type": "application/json",
                            },
                        )
                        if r.status_code in (400, 409, 413, 422):
                            app.state.stats["dropped"] += 1
                        else:
                            r.raise_for_status()
                        with db() as sql:
                            sql.execute("DELETE FROM outbox WHERE id=?", (row["id"],))
                    delay = 1
                except (httpx.HTTPError, ValueError, OSError, sqlite3.Error):
                    app.state.stats["errors"] += 1
                    delay = min(60, delay * 2)
                await asyncio.sleep(delay)

    t = asyncio.create_task(delivery())
    yield
    t.cancel()
    with suppress(asyncio.CancelledError):
        await t
    await app.state.http.aclose()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


async def inspect(req, body):
    s = req.app.state
    s.stats["requests"] += 1
    if not s.enabled:
        s.stats["skipped"] += 1
        return "paused"
    if req.method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        s.stats["skipped"] += 1
        return "unsupported-method"
    ctype = req.headers.get("content-type", "").split(";")[0].strip().lower()
    try:
        fields = extract_values(req.url.query, body, ctype)
        if not fields:
            s.stats["skipped"] += 1
            return "no-configured-fields"
        # Bounded wait: monitoring must not queue unbounded ML jobs during overload.
        try:
            await asyncio.wait_for(s.sem.acquire(), timeout=0.05)
        except TimeoutError:
            s.stats["skipped"] += 1
            return "overload-skipped"
        try:
            result = await run_in_threadpool(s.detector.analyze, fields)
        finally:
            s.sem.release()
        s.stats["analyzed"] += 1
        if result["label"] == "SQL Injection":
            s.stats["detected"] += 1
            worst = max(result["results"], key=lambda x: x["attack_probability"])
            ip = client_ip(
                req.client.host, req.headers.get("x-forwarded-for", ""), TRUSTED
            )
            e = {
                "id": str(uuid.uuid4()),
                "occurred_at": utc(),
                "source_ip": ip,
                "endpoint": endpoint(req.url.path),
                "method": req.method,
                "attack_type": "SQL Injection",
                "redacted_input": "[REDACTED: input values withheld at source]",
                "field": worst["field"],
                "score": result["attack_probability"],
                "threshold": result["threshold"],
                "model_version": result["model_version"],
                "model_sha256": s.detector.metadata["model_sha256"],
            }
            if not enqueue(e):
                s.stats["dropped"] += 1
        return "analyzed"
    except (ValueError, UnicodeError, RecursionError):
        s.stats["skipped"] += 1
        return "unparseable-skipped"
    except Exception:
        # Never log exception strings: upstream libraries may embed input values.
        s.stats["errors"] += 1
        return "inference-error"


def filter_headers(raw):
    connection = set()
    for k, v in raw:
        if k.lower() == b"connection":
            connection.update(x.strip().lower() for x in v.decode("latin1").split(","))
    return [
        (k, v) for k, v in raw if k.decode("latin1").lower() not in HOPS | connection
    ]


@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"],
)
async def proxy(req: Request, path: str):
    if req.headers.get("upgrade"):
        return JSONResponse(
            {
                "detail": "WebSocket is not supported on inspection gateway; configure separate bypass route explicitly"
            },
            426,
        )
    # Bodies are passed unchanged; >64KiB streamed without inspecting the body or query.
    stream = req.stream()
    chunks = []
    size = 0
    oversize = False
    async for chunk in stream:
        chunks.append(chunk)
        size += len(chunk)
        if size > LIMIT:
            oversize = True
            break
    if oversize:
        req.app.state.stats["requests"] += 1
        req.app.state.stats["skipped"] += 1
        coverage = "large-body-skipped"

        async def body_iter():
            for chunk in chunks:
                yield chunk
            async for chunk in stream:
                yield chunk

        data = body_iter()
    else:
        data = b"".join(chunks)
        coverage = await inspect(req, data)
    # Construct origin-bound URL; a user path can never select another upstream host.
    url = httpx.URL(UP).copy_with(
        raw_path=req.scope.get("raw_path", b"/")
        + (b"?" + req.scope["query_string"] if req.scope.get("query_string") else b"")
    )
    headers = filter_headers(req.headers.raw)
    headers = [
        (k, v)
        for k, v in headers
        if k.lower()
        not in (
            b"forwarded",
            b"x-forwarded-for",
            b"x-forwarded-host",
            b"x-forwarded-proto",
        )
    ]
    peer = client_ip(req.client.host, req.headers.get("x-forwarded-for", ""), TRUSTED)
    headers.append((b"x-forwarded-for", peer.encode()))
    # External scheme comes from trusted operator configuration, never a client header.
    public = os.getenv("PUBLIC_ORIGIN", "")
    if public:
        pu = urlsplit(public)
        headers = [(k, v) for k, v in headers if k.lower() != b"host"]
        headers.extend(
            [(b"host", pu.netloc.encode()), (b"x-forwarded-proto", pu.scheme.encode())]
        )
    # Upstream must independently validate allowed Host headers.
    try:
        upstream = req.app.state.http.build_request(
            req.method, url, headers=headers, content=data
        )
        r = await req.app.state.http.send(upstream, stream=True)
    except httpx.HTTPError:
        observe_response(req, 502, peer)
        return JSONResponse({"detail": "upstream unavailable"}, 502)
    observe_response(req, r.status_code, peer)

    async def response_body():
        try:
            async for b in r.aiter_raw():
                yield b
        finally:
            await r.aclose()

    out = StreamingResponse(response_body(), status_code=r.status_code)
    rh = filter_headers(r.headers.raw)
    if public:
        rh = [
            (
                k,
                (
                    (public + v.decode("latin1")[len(UP) :]).encode("latin1")
                    if k.lower() == b"location"
                    and (
                        v.decode("latin1") == UP
                        or v.decode("latin1").startswith(UP + "/")
                    )
                    else v
                ),
            )
            for k, v in rh
        ]
    out.raw_headers = rh + [(b"x-khaled-inspection", coverage.encode())]
    return out


def observe_response(req, status, peer):
    state = req.app.state
    if not state.enabled:
        return
    label = endpoint(req.url.path)
    kind = None
    ip = None
    if status >= 500 and not state.origin_failed:
        state.origin_failed = True
        kind = "origin_failure"
    elif status < 500 and state.origin_failed:
        state.origin_failed = False
        kind = "origin_recovered"
    if status in (401, 403) and label != "/{unregistered}" and kind is None:
        now = time.monotonic()
        key = (peer, label)
        times = [t for t in state.denials.get(key, []) if t > now - 60]
        times.append(now)
        state.denials[key] = times[-6:]
        state.denials.move_to_end(key)
        if len(state.denials) > 2048:
            state.denials.popitem(last=False)
        if len(times) == 5:
            kind = "access_denied"
            ip = peer
    if kind:
        try:
            if not enqueue(
                dict(
                    id=str(uuid.uuid4()),
                    kind=kind,
                    source_ip=ip,
                    status=status,
                    endpoint=label,
                )
            ):
                state.stats["dropped"] += 1
        except (OSError, sqlite3.Error):
            state.stats["errors"] += 1
