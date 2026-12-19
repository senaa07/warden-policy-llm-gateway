"""Request relay for the web live checks: runs in a one-shot container on the `core` network (the
browser api has no host port) and answers JSON lines on stdin with JSON lines on stdout. It holds one
login per user name; the shared demo password comes from WARDEN_UI_PASSWORD in this container's
environment and is never written to stdout. Standard library only."""

import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("WEB_API_URL", "http://api:8001")
ORIGIN = os.environ["WARDEN_UI_ORIGIN"].split(",")[0].strip()  # the first of the list
COOKIE = "__Host-warden_session"
sessions: dict[str, dict[str, str]] = {}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: object, **k: object) -> None:
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def headers(who: str | None, mutating: bool) -> dict[str, str]:
    h = {"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}
    s = sessions.get(who or "")
    if s:
        h["Cookie"] = f"{COOKIE}={s['cookie']}"
        if mutating:
            h["X-CSRF-Token"] = s["csrf"] or fetch_csrf(who or "")
    return h


def call(method: str, path: str, h: dict[str, str], body: object = None, timeout: float = 30):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    try:
        return OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        return e


def fetch_csrf(who: str) -> str:
    r = call("GET", "/api/v1/session", headers(who, False))
    token = json.loads(r.read())["csrf_token"]
    sessions[who]["csrf"] = token
    return token


def parse(raw: bytes) -> object:
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode(errors="replace")


def login(who: str, password: str) -> dict[str, object]:
    r = call("POST", "/api/v1/login", headers(None, False), {"username": who, "password": password})
    out: dict[str, object] = {"status": r.status, "body": parse(r.read())}
    for c in r.headers.get_all("Set-Cookie") or []:
        if c.startswith(COOKIE + "="):
            sessions[who] = {"cookie": c.split(";", 1)[0].split("=", 1)[1], "csrf": ""}
    return out


def sse(who: str, path: str, until: list[str], timeout: float) -> dict[str, object]:
    """Reads the event stream until an event of a kind in `until` (or run_ended) or the timeout."""
    deadline = time.monotonic() + timeout
    events: list[dict[str, object]] = []
    h = headers(who, False) | {"Accept": "text/event-stream"}
    r = call("GET", path, h, timeout=timeout)
    if r.status != 200:
        return {"status": r.status, "events": [], "body": parse(r.read())}
    kind = ""
    try:
        while time.monotonic() < deadline:
            line = r.readline()
            if not line:
                break
            line = line.decode().rstrip("\n")
            if line.startswith("event: "):
                kind = line[7:]
            elif line.startswith("data: "):
                events.append({"kind": kind, "data": json.loads(line[6:])})
                if kind in until or kind == "run_ended":
                    break
    except (TimeoutError, OSError):
        pass
    finally:
        r.close()
    return {"status": 200, "events": events}


def handle(cmd: dict[str, object]) -> dict[str, object]:
    op, who = cmd["op"], str(cmd.get("who", ""))
    if op == "login":
        pw = cmd.get("password")
        return login(who, os.environ["WARDEN_UI_PASSWORD"] if pw is None else str(pw))
    if op == "sse":
        return sse(who, str(cmd["path"]), list(cmd.get("until", [])), float(cmd.get("timeout", 60)))
    method = str(cmd.get("method", "GET"))
    r = call(method, str(cmd["path"]), headers(who, method != "GET"), cmd.get("json"))
    return {"status": r.status, "body": parse(r.read())}


for line in sys.stdin:
    if not line.strip():
        continue
    try:
        out = handle(json.loads(line))
    except Exception as e:  # noqa: BLE001 - reported to the test, which fails on it
        out = {"error": f"{type(e).__name__}: {e}"}
    print(json.dumps(out), flush=True)
