"""Start a localhost-only workshop with a persistent owner account and a real HTTP origin."""

import argparse
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, build_opener, ProxyHandler, HTTPCookieProcessor

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "runtime/workshop"
ORIGIN, AGENT, CENTRAL = (f"http://127.0.0.1:{p}" for p in (9000, 8100, 8000))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify request forwarding and model coverage, then exit",
    )
    args = parser.parse_args()
    STATE.mkdir(mode=0o700, exist_ok=True, parents=True)
    lock = STATE / "running.lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise SystemExit(
            "Workshop lock exists. Stop the previous workshop first. Remove runtime/workshop/running.lock only after checking no workshop processes remain."
        ) from None
    os.write(fd, str(os.getpid()).encode())
    os.close(fd)
    processes = []
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor())

    def fetch(url, payload=None, csrf=None):
        headers = {"Content-Type": "application/json"}
        if csrf:
            headers["X-CSRF-Token"] = csrf
        data = json.dumps(payload).encode() if payload is not None else None
        with opener.open(Request(url, data, headers), timeout=3) as response:
            return response.read(), response.headers

    def start(module, port, env, url):
        child = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                module + ":app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--no-proxy-headers",
                "--no-access-log",
            ],
            cwd=ROOT,
            env={**os.environ, **env},
        )
        processes.append(child)
        for _ in range(75):
            if child.poll() is not None:
                break
            try:
                fetch(url)
                time.sleep(0.2)
                if child.poll() is None:
                    return
            except (URLError, TimeoutError):
                time.sleep(0.2)
        raise RuntimeError(
            f"{module} failed on port {port}; check for a port conflict and read the error above"
        )

    def halt(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, halt)
    try:
        credential_file = STATE / "credentials.json"
        if credential_file.exists():
            data = json.loads(credential_file.read_text())
        else:
            data = {
                "owner_password": secrets.token_urlsafe(22),
                "demo_password": secrets.token_urlsafe(18),
            }
            fd = os.open(credential_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                json.dump(data, stream)
        start(
            "monitor.central",
            8000,
            {
                "ADMIN_USER": "khaled",
                "ADMIN_PASSWORD": data["owner_password"],
                "CENTRAL_DB": str(STATE / "central.db"),
                "COOKIE_SECURE": "false",
                "TELEGRAM_BOT_TOKEN": "",
                "OPENAI_API_KEY": "",
            },
            CENTRAL + "/health",
        )
        csrf = json.loads(
            fetch(
                CENTRAL + "/api/login",
                {"username": "khaled", "password": data["owner_password"]},
            )[0]
        )["csrf"]
        site_file = STATE / "site.json"
        if not site_file.exists():
            site = fetch(CENTRAL + "/api/sites", {"name": "Local workshop"}, csrf)[0]
            fd = os.open(site_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(site)
        token = json.loads(site_file.read_text())["token"]
        start(
            "monitor.demo",
            9000,
            {
                "DEMO_PASSWORD": data["demo_password"],
                "DEMO_DB": str(STATE / "origin.db"),
            },
            ORIGIN + "/",
        )
        start(
            "monitor.agent",
            8100,
            {
                "AGENT_TOKEN": token,
                "CENTRAL_URL": CENTRAL,
                "UPSTREAM_URL": ORIGIN,
                "AGENT_DB": str(STATE / "outbox.db"),
                "TRUSTED_PROXY_CIDRS": "",
                "ALLOW_INSECURE_LOCAL": "true",
                "PUBLIC_ORIGIN": AGENT,
                "HEARTBEAT_SECONDS": "2",
            },
            AGENT + "/",
        )
        _, headers = fetch(AGENT + "/search?q=notebook")
        if headers.get("X-Khaled-Inspection") != "analyzed":
            raise RuntimeError(
                "Request forwarded, but inference was not performed. Check whether this site is paused in Sites."
            )
        if args.check:
            print(
                "PASS: local central, origin, agent and original model analyzed a benign HTTP request.",
                flush=True,
            )
            return
        print(
            f'\nDashboard: {CENTRAL}\nExample site through agent: {AGENT}/login\nUsername: khaled\nDashboard password: {data["owner_password"]}\nExample-site password: {data["demo_password"]}\nPress Ctrl+C to stop all three processes. Do not share the passwords.',
            flush=True,
        )
        while all(p.poll() is None for p in processes):
            time.sleep(0.5)
        raise RuntimeError("A service exited unexpectedly; see output above.")
    except KeyboardInterrupt:
        print("\nStopping workshop.")
    finally:
        for child in reversed(processes):
            child.terminate()
        for child in processes:
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        lock.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
