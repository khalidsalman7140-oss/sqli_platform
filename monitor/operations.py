import asyncio
import json
import logging
import os
import re
import time
import sqlite3
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from monitor.common import utc

EVENTS = {
    "sql_injection": (
        "high",
        "Review application logs and verify parameterized queries.",
    ),
    "access_denied": (
        "medium",
        "Correlate repeated denials with authorized application logs.",
    ),
    "origin_failure": ("high", "Check origin health and reverse proxy connectivity."),
    "origin_recovered": ("info", "Verify application availability independently."),
    "agent_offline": ("high", "Check the agent process, network and credentials."),
    "agent_online": (
        "info",
        "Check that monitored routes still pass through the agent.",
    ),
    "inspection_issue": (
        "medium",
        "Check agent resource, inference and delivery counters.",
    ),
}


def initialize(db):
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS operations_events(id INTEGER PRIMARY KEY, event_key TEXT UNIQUE, at TEXT NOT NULL, site TEXT, kind TEXT, ip TEXT, detail TEXT);
        CREATE INDEX IF NOT EXISTS operations_time ON operations_events(at);
        CREATE TABLE IF NOT EXISTS operations_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS agent_presence(site TEXT PRIMARY KEY, online INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS telegram_jobs(id TEXT PRIMARY KEY, recipient INTEGER, kind TEXT, text TEXT, next_at REAL, attempts INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS project_profiles(id INTEGER PRIMARY KEY, name TEXT, specialty TEXT, role TEXT, bio TEXT, contributions TEXT, purpose TEXT, photo INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS operations_reviews(event_id INTEGER PRIMARY KEY, status TEXT NOT NULL);
        INSERT OR IGNORE INTO project_profiles VALUES(1,'Khaled Salman','Software engineering','Project owner and lead developer','','Design and development','Cybersecurity monitoring research',1);
        """)

        conn.execute(
            """INSERT OR IGNORE INTO operations_events(event_key,at,site,kind,ip,detail)
            SELECT 'sqli:' || id, received_at, site_id, 'sql_injection', json_extract(event,'$.source_ip'),
            'Imported historical SQL alert; open SQL Injection Alerts for model details.' FROM alerts"""
        )
        conn.execute("""INSERT OR IGNORE INTO operations_reviews
            SELECT e.id,a.status FROM operations_events e JOIN alerts a ON e.event_key='sqli:' || a.id
            WHERE a.status!='new'""")


def get(conn, key, default=None):
    row = conn.execute(
        "SELECT value FROM operations_settings WHERE key=?", (key,)
    ).fetchone()
    return json.loads(row[0]) if row else default


def put(conn, key, value):
    conn.execute(
        "INSERT OR REPLACE INTO operations_settings VALUES(?,?)",
        (key, json.dumps(value)),
    )


def record(conn, key, site, kind, ip, detail, at=None):
    result = conn.execute(
        "INSERT OR IGNORE INTO operations_events(event_key,at,site,kind,ip,detail) VALUES(?,?,?,?,?,?)",
        (key, at or utc(), site, kind, ip, detail),
    )
    if not result.rowcount:
        return
    settings = get(conn, "telegram", {})
    if kind not in settings.get("kinds", []) or not token(conn):
        return
    label = conn.execute("SELECT name FROM sites WHERE id=?", (site,)).fetchone()
    severity, action = EVENTS[kind]
    text = f"{kind} | {severity}\n{at or utc()}\nSite: {label[0] if label else site}\n{detail}\nAction: {action}"
    if ip and settings.get("include_ip"):
        text += f"\nSource IP: {ip}"
    for recipient in settings["recipients"]:
        queue(conn, f"{key}:{recipient}", recipient, kind, text)


def queue(conn, key, recipient, kind, text):
    if conn.execute("SELECT count(*) FROM telegram_jobs").fetchone()[0] < 5000:
        conn.execute(
            "INSERT OR IGNORE INTO telegram_jobs(id,recipient,kind,text,next_at) VALUES(?,?,?,?,?)",
            (key, recipient, kind, text[:3800], time.time()),
        )
    else:
        put(conn, "telegram_status", "queue_full")


def token(conn):
    if os.getenv("TELEGRAM_BOT_TOKEN"):
        return os.environ["TELEGRAM_BOT_TOKEN"]
    encrypted = get(conn, "telegram_token")
    if encrypted and os.getenv("SETTINGS_ENCRYPTION_KEY"):
        try:
            return (
                Fernet(os.environ["SETTINGS_ENCRYPTION_KEY"].encode())
                .decrypt(encrypted.encode())
                .decode()
            )
        except Exception:
            return None
    return None


def snapshot(conn, hours=24, today=False, event=None, site=None):
    now = datetime.now(timezone.utc)
    start = (
        now.replace(hour=0, minute=0, second=0, microsecond=0)
        if today
        else now - timedelta(hours=hours)
    )
    criterion = "e.at>=? AND e.at<=?"
    args = [start.isoformat(), now.isoformat()]
    if event is not None:
        criterion, args = "e.id=?", [event]
    if site:
        criterion += " AND e.site=?"
        args.append(site)
    source = (
        " FROM operations_events e LEFT JOIN sites s ON e.site=s.id LEFT JOIN operations_reviews r ON e.id=r.event_id WHERE "
        + criterion
    )
    counts = dict(
        conn.execute(
            "SELECT e.kind,count(*)" + source + " GROUP BY e.kind", args
        ).fetchall()
    )
    rows = conn.execute(
        "SELECT e.*,s.name AS site_name,coalesce((SELECT a.status FROM alerts a WHERE e.event_key='sqli:' || a.id),r.status,'new') AS status"
        + source
        + " ORDER BY e.at DESC,e.id DESC LIMIT 100",
        args,
    )
    evidence = []
    for row in rows:
        detail = dict(row)
        detail["severity"], detail["recommendation"] = EVENTS[row["kind"]]
        evidence.append(detail)
    top = [
        dict(row)
        for row in conn.execute(
            "SELECT e.ip AS ip,count(*) AS count"
            + source
            + " AND e.kind='sql_injection' AND e.ip IS NOT NULL GROUP BY e.ip ORDER BY count DESC,e.ip LIMIT 10",
            args,
        )
    ]
    agents = [
        dict(row)
        for row in conn.execute(
            "SELECT s.id,s.name,s.last_seen,s.enabled,p.online FROM sites s LEFT JOIN agent_presence p ON s.id=p.site ORDER BY s.name LIMIT 100"
        )
    ]
    return {
        "from_utc": start.isoformat(),
        "to_utc": now.isoformat(),
        "counts": counts,
        "events": evidence,
        "top_sql_sources": top,
        "agents": agents,
    }


def report_text(data, arabic=False, include_ip=False):
    title = (
        "تقرير المراقبة — بيانات مؤكدة (UTC)"
        if arabic
        else "Monitoring report — recorded evidence (UTC)"
    )
    lines = [
        title,
        f"{data['from_utc'][:19]} → {data['to_utc'][:19]}",
        ", ".join(f"{k}: {n}" for k, n in data["counts"].items())
        or ("لا أحداث مسجلة" if arabic else "No recorded events"),
    ]
    for entry in sorted(data["events"][:24], key=lambda item: item["at"]):
        ip = f" · {entry['ip']}" if include_ip and entry["ip"] else ""
        lines.append(
            f"#{entry['id']} {entry['at'][:19]} {entry['kind']} · {entry['site_name'] or entry['site']}{ip}"
        )
    lines.append(
        "Agents / الوكلاء: "
        + ", ".join(
            f"{a['name']}: { {1:'online',0:'offline',None:'unknown'}[a['online']] }"
            for a in data["agents"][:12]
        )
    )
    lines.append(
        "الاستنتاج: التسجيل ليس إثباتاً لاختراق. تحقق من سجلات التطبيق."
        if arabic
        else "Interpretation: a recorded signal is not proof of compromise. Verify origin logs."
    )
    if len(data["events"]) > 24 or len(data["agents"]) > 12:
        lines.append("Detail excerpt; full available evidence is in the dashboard.")
    return "\n".join(lines)


class ProviderFailure(Exception):
    def __init__(self, code, retry=5):
        self.code, self.retry = code, retry


async def telegram_call(client, secret, method, arguments):
    try:
        response = await client.post(
            f"https://api.telegram.org/bot{secret}/{method}", json=arguments
        )
        body = response.json()
        if response.is_error or body.get("ok") is not True:
            retry = body.get("parameters", {}).get("retry_after", 5)
            raise ProviderFailure(
                f"telegram_http_{response.status_code}", max(1, min(3600, int(retry)))
            )
        return body["result"]
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        raise ProviderFailure("telegram_unavailable") from None


def scan_presence(conn):
    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(seconds=int(os.getenv("AGENT_OFFLINE_SECONDS", "60")))
    ).isoformat()
    for row in conn.execute(
        "SELECT s.id,s.last_seen,p.online FROM sites s LEFT JOIN agent_presence p ON s.id=p.site WHERE s.last_seen IS NOT NULL"
    ).fetchall():
        online = int(row["last_seen"] >= cutoff)
        if online == row["online"]:
            continue
        conn.execute(
            "INSERT OR REPLACE INTO agent_presence VALUES(?,?)", (row["id"], online)
        )
        kind = "agent_online" if online else "agent_offline"
        record(
            conn,
            f"presence:{row['id']}:{kind}:{row['last_seen']}",
            row["id"],
            kind,
            None,
            "Heartbeat received" if online else "Heartbeat deadline exceeded",
        )


async def bot_poll(db, client):
    while True:
        try:
            with db() as conn:
                secret = token(conn)
                options = get(conn, "telegram", {})
                offset = get(conn, "telegram_offset", 0)
            if not secret or not options.get("recipients"):
                await asyncio.sleep(3)
                continue
            updates = await telegram_call(
                client,
                secret,
                "getUpdates",
                {
                    "offset": offset,
                    "timeout": 15,
                    "limit": 20,
                    "allowed_updates": ["message"],
                },
            )
            for update in updates:
                message = update.get("message", {})
                chat, sender = message.get("chat", {}), message.get("from", {})
                text = message.get("text", "").strip().lower()
                recipient = chat.get("id")
                with db() as conn:
                    current = get(conn, "telegram", {})
                    if token(conn) != secret:
                        break
                    if (
                        chat.get("type") == "private"
                        and recipient == sender.get("id")
                        and recipient in current.get("recipients", [])
                    ):
                        if text in (
                            "/today",
                            "/report",
                            "what happened today?",
                            "ماذا حدث اليوم؟",
                            "ماذا حدث اليوم",
                        ):
                            reply = report_text(
                                snapshot(conn, today=True),
                                any(ord(ch) > 127 for ch in text),
                                current.get("include_ip", False),
                            )
                        else:
                            reply = "Use /today or ماذا حدث اليوم؟ for the recorded UTC report."
                        queue(
                            conn,
                            f"reply:{update['update_id']}:{recipient}",
                            recipient,
                            "reply",
                            reply,
                        )
                    put(conn, "telegram_offset", update["update_id"] + 1)
            with db() as conn:
                put(conn, "telegram_poll", "ok")
        except (
            ProviderFailure,
            KeyError,
            TypeError,
            AttributeError,
            sqlite3.Error,
        ) as error:
            with db() as conn:
                put(
                    conn,
                    "telegram_poll",
                    getattr(error, "code", "invalid_provider_response"),
                )
            await asyncio.sleep(max(3, getattr(error, "retry", 5)))


async def run_operations(db):
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    async with httpx.AsyncClient(
        timeout=22, trust_env=False, follow_redirects=False
    ) as client:
        polling = asyncio.create_task(bot_poll(db, client))
        try:
            while True:
                try:
                    with db() as conn:
                        scan_presence(conn)
                        options = get(conn, "telegram", {})
                        secret = token(conn)
                        now = datetime.now(timezone.utc)
                        day = (now.date() - timedelta(days=1)).isoformat()
                        if (
                            secret
                            and options.get("daily")
                            and now.hour >= options.get("hour", 8)
                            and get(conn, "telegram_daily") != day
                        ):
                            counts = dict(
                                conn.execute(
                                    "SELECT kind,count(*) FROM operations_events WHERE at>=? AND at<? GROUP BY kind",
                                    (day, now.date().isoformat()),
                                ).fetchall()
                            )
                            text = f"Daily security summary | {day} UTC\n" + (
                                ", ".join(f"{k}: {v}" for k, v in counts.items())
                                or "No recorded events"
                            )
                            for recipient in options.get("recipients", []):
                                queue(
                                    conn,
                                    f"daily:{day}:{recipient}",
                                    recipient,
                                    "daily",
                                    text,
                                )
                            put(conn, "telegram_daily", day)
                        cutoff = (
                            now - timedelta(days=int(os.getenv("RETENTION_DAYS", "30")))
                        ).isoformat()
                        conn.execute(
                            "DELETE FROM operations_events WHERE at<?", (cutoff,)
                        )
                        conn.execute(
                            "DELETE FROM operations_reviews WHERE event_id NOT IN (SELECT id FROM operations_events)"
                        )
                        job = conn.execute(
                            "SELECT * FROM telegram_jobs WHERE next_at<=? ORDER BY next_at LIMIT 1",
                            (time.time(),),
                        ).fetchone()
                    if secret and job:
                        allowed = job["recipient"] in options.get(
                            "recipients", []
                        ) and (
                            job["kind"] in ("reply", "test")
                            or job["kind"] in options.get("kinds", [])
                            or job["kind"] == "daily"
                            and options.get("daily")
                        )
                        if allowed:
                            try:
                                await telegram_call(
                                    client,
                                    secret,
                                    "sendMessage",
                                    {
                                        "chat_id": job["recipient"],
                                        "text": job["text"],
                                        "protect_content": True,
                                    },
                                )
                            except ProviderFailure as error:
                                with db() as conn:
                                    put(conn, "telegram_status", error.code)
                                    if job["attempts"] >= 7:
                                        conn.execute(
                                            "DELETE FROM telegram_jobs WHERE id=?",
                                            (job["id"],),
                                        )
                                        put(
                                            conn,
                                            "telegram_status",
                                            "delivery_exhausted",
                                        )
                                    else:
                                        conn.execute(
                                            "UPDATE telegram_jobs SET attempts=attempts+1,next_at=? WHERE id=?",
                                            (
                                                time.time()
                                                + max(
                                                    error.retry, 2 ** job["attempts"]
                                                ),
                                                job["id"],
                                            ),
                                        )
                                await asyncio.sleep(1)
                                continue
                        with db() as conn:
                            conn.execute(
                                "DELETE FROM telegram_jobs WHERE id=?", (job["id"],)
                            )
                            if allowed:
                                put(conn, "telegram_status", "delivered")
                except Exception:
                    logging.getLogger(__name__).error(
                        "Operations cycle failed; retry scheduled"
                    )
                await asyncio.sleep(1)
        finally:
            polling.cancel()
            with suppress(asyncio.CancelledError):
                await polling


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BotSettings(StrictModel):
    recipients: list[int] = Field(max_length=10)
    kinds: list[str] = Field(max_length=10)
    daily: bool = False
    hour: int = Field(default=8, ge=0, le=23)
    include_ip: bool = False
    bot_token: SecretStr | None = None
    clear_token: bool = False


class Question(StrictModel):
    question: str = Field(min_length=1, max_length=600)
    hours: int = Field(default=24, ge=1, le=168)
    event: int | None = None
    site: str | None = Field(default=None, max_length=32)
    use_ai: bool = False


class Review(StrictModel):
    status: str = Field(pattern="^(new|investigating|resolved|false_positive)$")


class Profile(StrictModel):
    name: str = Field(min_length=1, max_length=80)
    specialty: str = Field(max_length=100)
    role: str = Field(max_length=100)
    bio: str = Field(max_length=800)
    contributions: str = Field(max_length=800)
    purpose: str = Field(max_length=800)
    photo: bool = False


async def assistant_analysis(question, evidence):
    key = os.getenv("OPENAI_API_KEY")
    model = os.getenv("OPENAI_MODEL")
    if not key or not model:
        return None, "provider_not_configured"
    # Send only aggregate counts to the optional provider, not IPs, names, logs or event text.
    sanitized = {
        "counts": evidence["counts"],
        "window_utc": [evidence["from_utc"], evidence["to_utc"]],
        "kinds": list(EVENTS),
    }
    try:
        async with httpx.AsyncClient(timeout=20, trust_env=False) as client:
            response = await client.post(
                "https://api.openai.com/v1/responses",
                headers={"Authorization": f"Bearer {key}"},
                json={
                    "model": model,
                    "store": False,
                    "max_output_tokens": 600,
                    "instructions": "Defensive analysis only. Distinguish recorded facts, interpretation, uncertainty and advice. Do not invent evidence, provide exploit instructions, propose intrusive tests, or claim access to files. Answer in the language of the question. Only aggregate evidence is available to you.",
                    "input": json.dumps(
                        {"question": question, "evidence": sanitized},
                        ensure_ascii=False,
                    ),
                },
            )
            response.raise_for_status()
            parts = [
                part["text"]
                for entry in response.json().get("output", [])
                if entry.get("type") == "message"
                for part in entry.get("content", [])
                if part.get("type") == "output_text"
            ]
            return ("\n".join(parts) or None), ("ok" if parts else "provider_empty")
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return None, "provider_unavailable"


def attach(app, db, admin, audit, rate, root):
    @app.get("/api/operations")
    def operations(
        hours: int = 24,
        event: int | None = None,
        site: str | None = None,
        session=Depends(admin),
    ):
        with db() as conn:
            return snapshot(conn, max(1, min(168, hours)), event=event, site=site)

    @app.patch("/api/operations/{event_id}")
    def change_review(event_id: int, review: Review, session=Depends(admin)):
        with db() as conn:
            if not conn.execute(
                "SELECT 1 FROM operations_events WHERE id=?", (event_id,)
            ).fetchone():
                raise HTTPException(404)
            conn.execute(
                "INSERT OR REPLACE INTO operations_reviews VALUES(?,?)",
                (event_id, review.status),
            )
            conn.execute(
                "UPDATE alerts SET status=? WHERE 'sqli:' || id=(SELECT event_key FROM operations_events WHERE id=?)",
                (review.status, event_id),
            )
            audit(conn, "event_" + review.status, event_id)
        return {"ok": True}

    @app.post("/api/assistant")
    async def assistant(payload: Question, request: Request, session=Depends(admin)):
        rate("assistant", 20)
        question = payload.question.lower()
        with db() as conn:
            data = snapshot(
                conn,
                payload.hours,
                today="today" in question or "اليوم" in question,
                event=payload.event,
                site=payload.site,
            )
        answer, status = (
            await assistant_analysis(payload.question, data)
            if payload.use_ai
            else (None, "not_requested")
        )
        return {
            "evidence": data,
            "report": report_text(data, any(ord(ch) > 127 for ch in question), True),
            "analysis": answer,
            "provider_status": status,
            "limitations": "Read-only. No arbitrary logs/files or commands. An IP is not a person; model scores do not prove compromise.",
        }

    @app.get("/api/telegram")
    def telegram_settings(session=Depends(admin)):
        with db() as conn:
            return {
                "configured": bool(token(conn)),
                "environment_token": bool(os.getenv("TELEGRAM_BOT_TOKEN")),
                "encrypted_storage": bool(os.getenv("SETTINGS_ENCRYPTION_KEY")),
                "settings": get(conn, "telegram", {}),
                "delivery": get(conn, "telegram_status"),
                "polling": get(conn, "telegram_poll"),
                "pending": conn.execute(
                    "SELECT count(*) FROM telegram_jobs"
                ).fetchone()[0],
                "kinds": list(EVENTS),
            }

    @app.put("/api/telegram")
    def configure_telegram(settings: BotSettings, session=Depends(admin)):
        if (
            any(not 0 < x < 2**53 for x in settings.recipients)
            or not set(settings.kinds) <= EVENTS.keys()
        ):
            raise HTTPException(
                422, "Use positive private chat IDs and known event types"
            )
        with db() as conn:
            if settings.bot_token or settings.clear_token:
                if os.getenv("TELEGRAM_BOT_TOKEN"):
                    raise HTTPException(409, "Environment token takes precedence")
                if settings.bot_token:
                    raw = settings.bot_token.get_secret_value()
                    if not re.fullmatch(r"[0-9]{4,20}:[A-Za-z0-9_-]{20,100}", raw):
                        raise HTTPException(422, "Invalid token format")
                    try:
                        encrypted = (
                            Fernet(
                                os.environ.get("SETTINGS_ENCRYPTION_KEY", "").encode()
                            )
                            .encrypt(raw.encode())
                            .decode()
                        )
                    except ValueError:
                        raise HTTPException(
                            409, "Set SETTINGS_ENCRYPTION_KEY on the server first"
                        ) from None
                    put(conn, "telegram_token", encrypted)
                else:
                    conn.execute(
                        "DELETE FROM operations_settings WHERE key='telegram_token'"
                    )
                put(conn, "telegram_offset", 0)
                conn.execute("DELETE FROM telegram_jobs")
            put(
                conn,
                "telegram",
                settings.model_dump(exclude={"bot_token", "clear_token"}),
            )
            previous = get(conn, "telegram_previous", {})
            if previous.get("include_ip", False) and not settings.include_ip:
                conn.execute("DELETE FROM telegram_jobs")
            put(conn, "telegram_previous", {"include_ip": settings.include_ip})
            audit(conn, "telegram_settings", "owner")
        return {"ok": True}

    @app.post("/api/telegram/test")
    async def telegram_test(session=Depends(admin)):
        rate("telegram-test", 3)
        with db() as conn:
            secret, options = token(conn), get(conn, "telegram", {})
        if not secret or not options.get("recipients"):
            raise HTTPException(
                409, "Configure a bot and at least one private recipient"
            )
        delivery = []
        async with httpx.AsyncClient(timeout=8, trust_env=False) as client:
            try:
                identity = await telegram_call(client, secret, "getMe", {})
            except ProviderFailure as error:
                raise HTTPException(502, error.code) from None
            for recipient in options["recipients"][:3]:
                try:
                    await telegram_call(
                        client,
                        secret,
                        "sendMessage",
                        {
                            "chat_id": recipient,
                            "text": "Khaled Sentinel: owner-requested Telegram connectivity test.",
                            "protect_content": True,
                        },
                    )
                    delivery.append({"recipient": recipient, "delivered": True})
                except ProviderFailure as error:
                    delivery.append(
                        {
                            "recipient": recipient,
                            "delivered": False,
                            "error": error.code,
                        }
                    )
        with db() as conn:
            audit(conn, "telegram_test", "owner")
        return {"bot": identity.get("username"), "delivery": delivery}

    @app.get("/api/founders")
    def founders(session=Depends(admin)):
        with db() as conn:
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM project_profiles ORDER BY id LIMIT 50"
                )
            ]

    @app.put("/api/founders/{profile_id}")
    def update_profile(profile_id: int, profile: Profile, session=Depends(admin)):
        if profile_id < 0 or profile.photo and profile_id != 1:
            raise HTTPException(
                422, "The supplied portrait is available for the owner only"
            )
        with db() as conn:
            if profile_id == 1 and profile.name != "Khaled Salman":
                raise HTTPException(422, "The primary owner name is fixed")
            fields = tuple(profile.model_dump().values())
            if profile_id == 0:
                if (
                    conn.execute("SELECT count(*) FROM project_profiles").fetchone()[0]
                    >= 50
                ):
                    raise HTTPException(409, "Founder capacity reached")
                profile_id = conn.execute(
                    "INSERT INTO project_profiles(name,specialty,role,bio,contributions,purpose,photo) VALUES(?,?,?,?,?,?,?)",
                    fields,
                ).lastrowid
            else:
                if not conn.execute(
                    "UPDATE project_profiles SET name=?,specialty=?,role=?,bio=?,contributions=?,purpose=?,photo=? WHERE id=?",
                    fields + (profile_id,),
                ).rowcount:
                    raise HTTPException(404)
            audit(conn, "founder_profile", profile_id)
        return {"id": profile_id}

    @app.get("/api/founder-portrait", dependencies=[Depends(admin)])
    def portrait():
        return FileResponse(root / "monitor/private/owner.jpg")
