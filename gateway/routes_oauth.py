"""OAuth callback forwarder and sandbox port exposure endpoints."""
from __future__ import annotations

from docker.errors import NotFound
from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
import asyncio
import hashlib
import httpx
import json
import os
import re
import time
import urllib.parse

from .config import BLOCKED_PORTS, INTERNAL_NET
from .db import execute, query
from .sessions import container_ip_on, dc, ensure_internal, listening_ports, run_bridge, scope_of
from .identity import check_origin

router = APIRouter()

OAUTH_RELAY_URL = os.getenv("OAUTH_RELAY_URL", "http://172.30.0.1:8787/forward")


def _extract_oauth_summary(body: str) -> str:
    h1 = re.search(r"<h1[^>]*>(.*?)</h1>", body, re.I | re.S)
    msg = re.search(r"id=.oc-message.[^>]*>(.*?)</p>", body, re.I | re.S)
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    parts = []
    for m in (h1, msg):
        if m:
            txt = re.sub(r"<[^>]+>", "", m.group(1)).strip()
            if txt:
                parts.append(txt)
    if parts:
        return " — ".join(parts)[:300]
    if title:
        return re.sub(r"<[^>]+>", "", title.group(1)).strip()[:200]
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body)).strip()[:200]


def _exec_loopback_in_container(container_name: str, target_url: str) -> dict:
    script = (
        "import json, urllib.request, urllib.error\n"
        "url = " + json.dumps(target_url) + "\n"
        "try:\n"
        "    with urllib.request.urlopen(url, timeout=10) as r:\n"
        "        print(json.dumps({'ok': True, 'status': r.status, 'body': r.read(65536).decode('utf-8', 'replace')}))\n"
        "except urllib.error.HTTPError as e:\n"
        "    print(json.dumps({'ok': 200 <= e.code < 400, 'status': e.code, 'body': e.read(65536).decode('utf-8', 'replace')}))\n"
        "except Exception as e:\n"
        "    print(json.dumps({'ok': False, 'error': str(e)}))\n"
    )
    container = dc().containers.get(container_name)
    if container.status != "running":
        return {"ok": False, "error": f"{container_name} not running"}
    res = container.exec_run(["python3", "-c", script])
    out = (res.output or b"").decode("utf-8", errors="replace").strip().splitlines()
    if not out:
        return {"ok": False, "error": f"empty response from {container_name}"}
    data = json.loads(out[-1])
    if data.get("ok"):
        return {
            "ok": True,
            "status_code": data.get("status", 200),
            "message": _extract_oauth_summary(data.get("body", "")) or f"HTTP {data.get('status', 200)}",
        }
    return {"ok": False, "error": data.get("error", "request_failed")}


@router.post("/api/oauth-callback")
async def forward_oauth_callback(request: Request):
    check_origin(request)
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    raw_url = str(payload.get("url", "")).strip()
    target = str(payload.get("target", "auto")).strip().lower()
    if target not in ("auto", "host", "workspace"):
        raise HTTPException(status_code=400, detail="Invalid target")

    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost"):
        raise HTTPException(status_code=400, detail="URL must start with http://127.0.0.1:<port>/ or http://localhost:<port>/")
    if not parsed.port or parsed.port < 1024 or parsed.port > 65535 or parsed.port in BLOCKED_PORTS:
        raise HTTPException(status_code=400, detail="Port must be between 1024 and 65535")

    normalized_url = urllib.parse.urlunparse(("http", f"127.0.0.1:{parsed.port}", parsed.path or "/", "", parsed.query, ""))

    async def try_host():
        async with httpx.AsyncClient(timeout=12.0) as client:
            r = await client.post(OAUTH_RELAY_URL, json={"url": normalized_url})
            data = r.json()
            if data.get("ok"):
                return {"ok": True, "target": "a1 host", "status_code": data.get("status_code", 200), "message": data.get("message", "OK")}
            return {"ok": False, "error": data.get("error", f"HTTP {r.status_code}")}

    def list_workspace_candidates():
        source = request.client.host if request.client else ""
        row = query("SELECT container FROM sessions WHERE ip = ?", (source,))
        names = [row[0]["container"]] if row and row[0]["container"] else []
        for c in dc().containers.list(filters={"status": "running"}):
            if c.name.startswith("ff-") and c.name not in names:
                names.append(c.name)
        return names

    errors = []
    if target in ("auto", "host"):
        try:
            res = await try_host()
            if res["ok"]:
                return res
            errors.append(f"a1 host: {res.get('error')}")
        except Exception as exc:
            errors.append(f"a1 host: {exc}")
        if target == "host":
            raise HTTPException(status_code=502, detail="; ".join(errors))

    if target in ("auto", "workspace"):
        candidates = await asyncio.to_thread(list_workspace_candidates)
        for cname in candidates:
            try:
                res = await asyncio.to_thread(_exec_loopback_in_container, cname, normalized_url)
                if res.get("ok"):
                    return {"ok": True, "target": cname, "status_code": res.get("status_code", 200), "message": res.get("message", "OK")}
                errors.append(f"{cname}: {res.get('error')}")
            except Exception as exc:
                errors.append(f"{cname}: {exc}")

    if target == "auto":
        for c in await asyncio.to_thread(lambda: [x.name for x in dc().containers.list(filters={"status": "running"}) if x.name.startswith("oh-agent-server-")]):
            try:
                res = await asyncio.to_thread(_exec_loopback_in_container, c, normalized_url)
                if res.get("ok"):
                    return {"ok": True, "target": c, "status_code": res.get("status_code", 200), "message": res.get("message", "OK")}
                errors.append(f"{c}: {res.get('error')}")
            except Exception as exc:
                errors.append(f"{c}: {exc}")

    raise HTTPException(status_code=502, detail="No listener responded on port " + str(parsed.port) + (" (" + "; ".join(errors) + ")" if errors else ""))


@router.post("/api/sandboxes/{sandbox}/expose/{port}")
async def expose(sandbox: str, port: int, request: Request):
    check_origin(request)
    if not re.fullmatch(r"oh-agent-server-[A-Za-z0-9]+", sandbox):
        raise HTTPException(status_code=400, detail="bad sandbox name")
    if port < 1024 or port > 65535 or port in BLOCKED_PORTS:
        raise HTTPException(status_code=400, detail="port not allowed")

    try:
        container = await asyncio.to_thread(dc().containers.get, sandbox)
    except NotFound:
        raise HTTPException(status_code=404, detail="sandbox not found")
    if container.status != "running":
        raise HTTPException(status_code=409, detail="sandbox not running")

    try:
        await asyncio.to_thread(ensure_internal, container)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"could not attach internal network: {exc}")

    ip = container_ip_on(container, INTERNAL_NET)
    if not ip:
        raise HTTPException(status_code=503, detail="sandbox has no internal address")

    try:
        ports = await asyncio.to_thread(listening_ports, container)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"could not read ports: {exc}")
    if port not in ports:
        raise HTTPException(status_code=404, detail=f"nothing listening on {port}")

    if scope_of(ports[port]) in ("public", "internal"):
        return {"url": f"http://{ip}:{port}/", "mode": "direct"}

    name = "pb-" + hashlib.sha1(f"{sandbox}:{port}".encode()).hexdigest()[:12]
    try:
        bridge = await asyncio.to_thread(dc().containers.get, name)
        if bridge.status != "running":
            await asyncio.to_thread(bridge.start)
    except NotFound:
        await asyncio.to_thread(run_bridge, name, sandbox, port, ip)

    execute(
        "INSERT OR REPLACE INTO bridges (name, sandbox, port, ip, created_at) VALUES (?,?,?,?,?)",
        (name, sandbox, port, ip, int(time.time())),
    )
    return {"url": f"http://{ip}:{port}/", "mode": "bridge"}
