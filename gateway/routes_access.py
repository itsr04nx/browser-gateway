"""Site Access Control (/api/access, /api/access/bulk) and Nginx include editor."""
from __future__ import annotations

from docker.errors import NotFound
from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from typing import Dict
from typing import List
import asyncio
import os
import re
import time

from .config import log
from .sessions import dc
from .identity import _identity, _is_admin

router = APIRouter()

NGINX_CONTAINER = os.getenv("NGINX_CONTAINER", "authelia-nginx")


NGINX_CONF_PATH = os.getenv("NGINX_CONF_PATH", "/etc/nginx/conf.d/default.conf")


INTERNAL_INCLUDE = "include /etc/nginx/snippets/internal-only.conf;"


ACCESS_BACKUP_DIR = os.getenv("ACCESS_BACKUP_DIR", "/app/access-backups")


ACCESS_SITE_LABELS = {
    "goto.rohan.run.place": "In-House DNS & Gotos",
    "internal.rohan.run.place": "Internal Hub / MyApps",
    "jobs.rohan.run.place": "Scheduled Jobs & Audit",
    "db.rohan.run.place": "Firm DB Explorer",
    "incidents.rohan.run.place": "Incident Viewer",
    "myai.rohan.run.place": "MyAI Copilot",
    "repo.rohan.run.place": "Repo Explorer",
    "ai.rohan.run.place": "Firm AI Gateway",
    "paperclip.rohan.run.place": "Paperclip Agents",
    "metrics.rohan.run.place": "Cluster Metrics",
    "browser.rohan.run.place": "Cloud Browser",
    "myapps.rohan.run.place": "MyApps Workspaces",
    "openhands.rohan.run.place": "OpenHands",
    "opencode.rohan.run.place": "OpenCode",
    "cockpit.rohan.run.place": "Cockpit Admin",
    "portainer.rohan.run.place": "Portainer",
    "mail.rohan.run.place": "SnappyMail",
    "mailpit.rohan.run.place": "Mailpit",
    "koel.rohan.run.place": "Koel Music",
    "firewall.rohan.run.place": "Firewall & Proxy",
    "status.rohan.run.place": "System Status",
    "user.rohan.run.place": "LLDAP User Directory",
    "auth.rohan.run.place": "SSO Portal",
    "ui.rohan.run.place": "RunUI Design System",
}


def _nginx_exec(cmd: str):
    try:
        container = dc().containers.get(NGINX_CONTAINER)
    except NotFound:
        raise HTTPException(status_code=503, detail="nginx container not found")
    res = container.exec_run(["/bin/sh", "-c", cmd])
    return res.exit_code, (res.output or b"").decode("utf-8", "replace")


def _read_nginx_conf() -> str:
    code, out = _nginx_exec("cat " + NGINX_CONF_PATH)
    if code != 0:
        raise HTTPException(status_code=503, detail="cannot read the nginx config")
    return out


def _server_blocks(lines: List[str]):
    blocks, start, depth = [], None, 0
    for i, line in enumerate(lines):
        s = line.strip()
        if start is None and re.match(r"^server\s*\{", s):
            start, depth = i, s.count("{") - s.count("}")
            continue
        if start is not None:
            depth += s.count("{") - s.count("}")
            if depth <= 0:
                blocks.append((start, i))
                start = None
    return blocks


def _block_names(lines: List[str], a: int, b: int) -> List[str]:
    for line in lines[a:b + 1]:
        s = line.strip()
        if s.startswith("server_name"):
            return [n for n in s[len("server_name"):].strip().rstrip(";").split()
                    if "." in n and not n.startswith("~") and not n.startswith('"')
                    and "$" not in n and "*" not in n]
    return []


def parse_access_sites(conf: str) -> List[dict]:
    lines = conf.splitlines()
    sites: Dict[str, bool] = {}
    for a, b in _server_blocks(lines):
        names = _block_names(lines, a, b)
        if not names:
            continue
        internal = any(INTERNAL_INCLUDE in line for line in lines[a:b + 1])
        for name in names:
            sites[name] = sites.get(name, False) or internal
    return [{"host": h, "label": ACCESS_SITE_LABELS.get(h, h), "internal": sites[h]}
            for h in sorted(sites)]


def _set_host_internal(conf: str, host: str, internal: bool):
    lines = conf.splitlines()
    blocks = [bl for bl in _server_blocks(lines) if host in _block_names(lines, *bl)]
    if not blocks:
        return None
    for a, b in reversed(blocks):
        has = any(INTERNAL_INCLUDE in line for line in lines[a:b + 1])
        if internal and not has:
            lines.insert(a + 1, "    " + INTERNAL_INCLUDE)
        elif not internal and has:
            lines = [line for i, line in enumerate(lines)
                     if not (a <= i <= b and INTERNAL_INCLUDE in line)]
    return "\n".join(lines) + "\n"


def _write_nginx_conf(conf: str) -> dict:
    import io, tarfile
    container = dc().containers.get(NGINX_CONTAINER)
    data = conf.encode("utf-8")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("rui-default.conf")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    container.put_archive("/tmp", buf.getvalue())
    cmd = (
        "set -e; cp {p} /tmp/rui-default.prev; cat /tmp/rui-default.conf > {p}; "
        "if nginx -t 2>/tmp/rui-nginx-test.log; then nginx -s reload; echo TEST_OK; "
        "else cat /tmp/rui-nginx-test.log; cat /tmp/rui-default.prev > {p}; nginx -s reload; "
        "echo TEST_FAILED; exit 3; fi"
    ).format(p=NGINX_CONF_PATH)
    code, out = _nginx_exec(cmd)
    return {"ok": code == 0, "output": out.strip()[-2000:]}


@router.get("/api/access")
async def api_access(request: Request):
    user, groups = await _identity(request)
    conf = await asyncio.to_thread(_read_nginx_conf)
    sites = await asyncio.to_thread(parse_access_sites, conf)
    return {"admin": _is_admin(user, groups), "user": user or "", "sites": sites}


@router.post("/api/access")
async def api_access_set(request: Request):
    user, groups = await _identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if not _is_admin(user, groups):
        raise HTTPException(status_code=403, detail="admins only")
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="bad JSON")
    host = str(payload.get("host") or "").strip().lower()
    internal = bool(payload.get("internal"))
    conf = await asyncio.to_thread(_read_nginx_conf)
    if host not in {s["host"] for s in parse_access_sites(conf)}:
        raise HTTPException(status_code=404, detail="unknown site")
    new_conf = _set_host_internal(conf, host, internal)
    if new_conf is None or new_conf == conf:
        return {"ok": True, "changed": False, "host": host, "internal": internal}
    try:
        os.makedirs(ACCESS_BACKUP_DIR, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        with open(os.path.join(ACCESS_BACKUP_DIR, f"default.conf.{stamp}"), "w") as fh:
            fh.write(conf)
    except Exception as exc:
        log.warning("access backup failed: %s", exc)
    result = await asyncio.to_thread(_write_nginx_conf, new_conf)
    log.info("access toggle host=%s internal=%s by=%s ok=%s", host, internal, user, result["ok"])
    if not result["ok"]:
        raise HTTPException(status_code=400, detail=result["output"] or "nginx rejected the config")
    return {"ok": True, "changed": True, "host": host, "internal": internal, "output": result["output"]}


@router.post("/api/access/bulk")
async def api_access_bulk(request: Request):
    user, groups = await _identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if not _is_admin(user, groups):
        raise HTTPException(status_code=403, detail="admins only")
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="bad JSON")
    raw_hosts = payload.get("hosts")
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise HTTPException(status_code=400, detail="hosts list required")
    internal = bool(payload.get("internal"))
    wanted = sorted({str(h or "").strip().lower() for h in raw_hosts if str(h or "").strip()})

    conf = await asyncio.to_thread(_read_nginx_conf)
    known = {s["host"] for s in parse_access_sites(conf)}
    unknown = [h for h in wanted if h not in known]
    if unknown:
        raise HTTPException(status_code=404, detail=f"unknown site(s): {', '.join(unknown[:5])}")

    new_conf = conf
    changed = []
    skipped = []
    for h in wanted:
        updated = _set_host_internal(new_conf, h, internal)
        if updated is not None and updated != new_conf:
            new_conf = updated
            changed.append(h)
        else:
            skipped.append(h)

    if not changed:
        return {"ok": True, "changed": [], "skipped": skipped, "internal": internal}

    try:
        os.makedirs(ACCESS_BACKUP_DIR, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        with open(os.path.join(ACCESS_BACKUP_DIR, f"default.conf.bulk.{stamp}"), "w") as fh:
            fh.write(conf)
    except Exception as exc:
        log.warning("access bulk backup failed: %s", exc)

    result = await asyncio.to_thread(_write_nginx_conf, new_conf)
    log.info("access bulk count=%d internal=%s by=%s ok=%s", len(changed), internal, user, result["ok"])
    if not result["ok"]:
        raise HTTPException(status_code=400, detail=result["output"] or "nginx rejected the config")
    return {"ok": True, "changed": changed, "skipped": skipped, "internal": internal, "output": result["output"]}
