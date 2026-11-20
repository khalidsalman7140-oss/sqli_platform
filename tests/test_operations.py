import asyncio
import json
import time
from datetime import datetime, timedelta, timezone

import httpx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from monitor import central, operations


def test_owner_permissions_and_secret_storage(tmp_path, monkeypatch):
    monkeypatch.setattr(central, "DB", str(tmp_path / "central.db"))
    monkeypatch.setattr(central, "SECURE", False)
    monkeypatch.setenv("ADMIN_PASSWORD", "long-local-test-password")
    monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)

    async def inert_worker(db):
        await asyncio.sleep(3600)

    monkeypatch.setattr(operations, "run_operations", inert_worker)
    with TestClient(central.app) as client:
        assert client.get("/api/operations").status_code == 401
        assert client.get("/api/founder-portrait").status_code == 401
        assert client.get("/assets/owner.jpg").status_code == 404
        auth = client.post(
            "/api/login",
            json={"username": "khaled", "password": "long-local-test-password"},
        )
        headers = {"X-CSRF-Token": auth.json()["csrf"]}
        secret = "123456:contract_test_secret_123456789"
        payload = {
            "recipients": [4321],
            "kinds": ["agent_offline"],
            "bot_token": secret,
        }
        assert client.put("/api/telegram", json=payload).status_code == 403
        assert (
            client.put("/api/telegram", json=payload, headers=headers).status_code
            == 200
        )
        assert secret not in client.get("/api/telegram").text
        with central.db() as conn:
            assert operations.token(conn) == secret
        assert secret.encode() not in (tmp_path / "central.db").read_bytes()
        invalid = client.put(
            "/api/telegram",
            json={**payload, "recipients": "INVALID_SECRET"},
            headers=headers,
        )
        assert invalid.status_code == 422 and "INVALID_SECRET" not in invalid.text
        profile = {
            "name": "Authorized contributor",
            "specialty": "Testing",
            "role": "Reviewer",
            "bio": "",
            "contributions": "",
            "purpose": "",
        }
        assert (
            client.put("/api/founders/0", json=profile, headers=headers).status_code
            == 200
        )
        assert len(client.get("/api/founders").json()) == 2
        assert client.get("/api/founder-portrait").status_code == 200


def test_worker_contract(tmp_path, monkeypatch):
    monkeypatch.setattr(central, "DB", str(tmp_path / "worker.db"))
    monkeypatch.setenv("ADMIN_PASSWORD", "long-local-test-password")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "contract_token")
    monkeypatch.setenv("AGENT_OFFLINE_SECONDS", "5")
    central.init()
    operations.initialize(central.db)
    now = datetime.now(timezone.utc)
    with central.db() as conn:
        conn.execute(
            "INSERT INTO sites(id,name,token_hash,last_seen) VALUES('site','Owned Site','hash',?)",
            ((now - timedelta(seconds=20)).isoformat(),),
        )
        operations.put(
            conn,
            "telegram",
            {
                "recipients": [42],
                "kinds": ["agent_offline", "agent_online", "origin_failure"],
                "daily": True,
                "hour": 0,
                "include_ip": False,
            },
        )
        operations.record(
            conn,
            "failure",
            "site",
            "origin_failure",
            "127.0.0.2",
            "Observed local origin failure",
        )
        operations.record(
            conn,
            "failure",
            "site",
            "origin_failure",
            "127.0.0.2",
            "Duplicate must not be sent",
        )
    calls = []
    delivered = []
    batches = 0
    failed = False

    async def handler(request):
        nonlocal batches, failed
        assert request.url.host == "api.telegram.org"
        method = request.url.path.split("/")[-1]
        payload = json.loads(request.content)
        calls.append(method)
        if method == "getUpdates":
            await asyncio.sleep(0.05)
            if batches == 0:
                batches += 1
                return httpx.Response(
                    200,
                    json={
                        "ok": True,
                        "result": [
                            {
                                "update_id": 1,
                                "message": {
                                    "chat": {"type": "private", "id": 99},
                                    "from": {"id": 99},
                                    "text": "/today",
                                },
                            },
                            {
                                "update_id": 2,
                                "message": {
                                    "chat": {"type": "private", "id": 42},
                                    "from": {"id": 42},
                                    "text": "ماذا حدث اليوم؟",
                                },
                            },
                        ],
                    },
                )
            return httpx.Response(200, json={"ok": True, "result": []})
        if not failed:
            failed = True
            return httpx.Response(
                429, json={"ok": False, "parameters": {"retry_after": 1}}
            )
        delivered.append(payload)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    real = httpx.AsyncClient
    monkeypatch.setattr(
        operations.httpx,
        "AsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(handler), **kw),
    )

    async def run():
        task = asyncio.create_task(operations.run_operations(central.db))
        try:
            for _ in range(120):
                await asyncio.sleep(0.08)
                if len(delivered) >= 4:
                    break
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    asyncio.run(run())
    assert "getUpdates" in calls and failed
    assert all(
        p["chat_id"] == 42 and p["protect_content"] and "127.0.0.2" not in p["text"]
        for p in delivered
    )
    assert sum("Observed local origin failure" in p["text"] for p in delivered) == 1
    assert any("Daily security summary" in p["text"] for p in delivered)
    assert any("تقرير المراقبة" in p["text"] for p in delivered)
    assert any("agent_offline" in p["text"] for p in delivered)
    with central.db() as conn:
        conn.execute(
            "UPDATE sites SET last_seen=? WHERE id='site'",
            (datetime.now(timezone.utc).isoformat(),),
        )
        operations.scan_presence(conn)
        assert operations.snapshot(conn)["counts"]["agent_online"] == 1
        assert operations.get(conn, "telegram_offset") == 3


def test_ai_provider_receives_aggregate_only(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "contract-only-key")
    monkeypatch.setenv("OPENAI_MODEL", "contract-model")

    async def handler(request):
        body = json.loads(request.content)
        assert request.url.host == "api.openai.com" and not body["store"]
        assert (
            "127.0.0.2" not in body["input"] and "secret-site-name" not in body["input"]
        )
        assert json.loads(body["input"])["evidence"]["counts"] == {"sql_injection": 2}
        return httpx.Response(
            200,
            json={
                "output": [
                    {
                        "type": "message",
                        "content": [
                            {"type": "output_text", "text": "Contract response"}
                        ],
                    }
                ]
            },
        )

    real = httpx.AsyncClient
    monkeypatch.setattr(
        operations.httpx,
        "AsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(handler), **kw),
    )
    evidence = {
        "from_utc": "a",
        "to_utc": "b",
        "counts": {"sql_injection": 2},
        "events": [{"ip": "127.0.0.2", "site": "secret-site-name"}],
    }
    assert asyncio.run(operations.assistant_analysis("Summarize", evidence)) == (
        "Contract response",
        "ok",
    )
