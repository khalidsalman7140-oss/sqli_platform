"""Local owned integration fixture. Real parameterized SQLite login; never execute injected SQL."""

import os, sqlite3, hashlib, secrets, json
from urllib.parse import parse_qs
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
DB = os.getenv("DEMO_DB", "runtime/demo.db")


@app.on_event("startup")
def init():
    Path(DB).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB) as c:
        c.execute(
            "CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,salt TEXT,hash TEXT)"
        )
        salt = secrets.token_hex(16)
        password = os.getenv("DEMO_PASSWORD")
        if not password:
            raise RuntimeError("Set DEMO_PASSWORD explicitly")
        h = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt), 310000
        ).hex()
        c.execute("INSERT OR REPLACE INTO users VALUES(?,?,?)", ("khaled", salt, h))


@app.get("/")
def home():
    return HTMLResponse(
        '<html dir="rtl"><meta charset="utf-8"><h1>موقع الاختبار المملوك للمشروع</h1><a href="/login">تسجيل الدخول</a></html>'
    )


@app.get("/login")
def form():
    return HTMLResponse(
        '<html dir="rtl"><meta charset="utf-8"><h1>تسجيل الدخول الحقيقي</h1><form method="post"><input name="username" autocomplete="username"><input name="password" type="password" autocomplete="current-password"><button>دخول</button></form></html>'
    )


@app.post("/login")
async def login(req: Request):
    b = await req.body()
    if "application/json" in req.headers.get("content-type", ""):
        try:
            d = json.loads(b)
        except ValueError:
            return JSONResponse({"ok": False}, 400)
    else:
        d = {k: v[0] for k, v in parse_qs(b.decode()).items()}
    user = str(d.get("username", ""))
    password = str(d.get("password", ""))
    with sqlite3.connect(DB) as c:
        row = c.execute(
            "SELECT salt,hash FROM users WHERE username=?", (user,)
        ).fetchone()
    ok = False
    if row:
        h = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(row[0]), 310000
        ).hex()
        ok = secrets.compare_digest(h, row[1])
    return JSONResponse(
        {
            "ok": ok,
            "message": (
                "Authenticated by parameterized SQL" if ok else "Invalid credentials"
            ),
        },
        status_code=200 if ok else 401,
    )


@app.get("/search")
def search(q: str = ""):
    return {"ok": True, "length": len(q)}


@app.post("/upload")
async def upload(r: Request):
    n = 0
    async for b in r.stream():
        n += len(b)
    return {"bytes": n}
