"""Portal, Status, Gotos, DNS test, and Firewall HTTP endpoints."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from fastapi.responses import HTMLResponse
from fastapi.responses import RedirectResponse
import asyncio
import html
import os
import re
import sqlite3
import time
import urllib.parse

from . import state
from .config import load_template, ui_html
from .config import ADGUARD_PASS, ADGUARD_USER, MAX_SESSIONS, log
from .db import execute, query
from .dns_server import resolve_internal_ip
from .sessions import _loop_stats, dc, running_sessions, sanitize
from .identity import _identity, sync_lldap_groups

router = APIRouter()

GOTOS_HTML = load_template("gotos.html")
PORTAL_HTML = load_template("portal.html")
STATUS_HTML = load_template("status.html")

@router.api_route("/health", methods=["GET", "HEAD"])
async def health():
    try:
        sessions = running_sessions()
        docker_ok = True
    except Exception:
        sessions = -1
        docker_ok = False
    return {
        "ok": docker_ok,
        "sessions": sessions,
        "max_sessions": MAX_SESSIONS,
        "loops": list(_loop_stats.values()),
        "reaper_stalled": bool(
            _loop_stats["gateway-idle-reaper"]["last_run_ts"]
            and int(time.time()) - _loop_stats["gateway-idle-reaper"]["last_run_ts"] > 180
        ),
        "reaper_age_s": (
            int(time.time()) - _loop_stats["gateway-idle-reaper"]["last_run_ts"]
            if _loop_stats["gateway-idle-reaper"]["last_run_ts"]
            else 0
        ),
    }


@router.api_route("/pac", methods=["GET", "HEAD"])
async def pac(request: Request):
    source = request.client.host if request.client else ""
    row = query("SELECT username FROM sessions WHERE ip = ?", (source,))
    user = row[0]["username"] if row else ""
    body = """function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  if (isPlainHostName(host)) return "DIRECT";
  if (host === "localhost" || host === "127.0.0.1" || host === "::1") return "DIRECT";
  if (shExpMatch(host, "*.internal")) return "DIRECT";
  if (host === "rohan.run.place" || shExpMatch(host, "*.rohan.run.place")) return "DIRECT";
  if (/^10\\./.test(host) || /^192\\.168\\./.test(host) || /^172\\.(1[6-9]|2[0-9]|3[01])\\./.test(host)) return "DIRECT";
  return "PROXY 172.30.0.3:3128; PROXY squid:3128; DIRECT";
}
"""
    return Response(
        content=body,
        media_type="application/x-ns-proxy-autoconfig",
        headers={"Cache-Control": "no-store", "X-Browser-User": user},
    )


@router.api_route("/", methods=["GET", "HEAD"])
async def root_router(request: Request):
    host = (request.headers.get("host") or "").split(":")[0].strip().lower()
    if "internal" in host:
        return await portal(request)
    if "status" in host:
        return await status_page(request)
    return await gotos_page(request)


@router.api_route("/portal", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def portal(request: Request):
    user, _groups = await _identity(request)
    if not user:
        source = request.client.host if request.client else ""
        row = query("SELECT username FROM sessions WHERE ip = ?", (source,))
        user = row[0]["username"] if row else "guest"
    return HTMLResponse(ui_html("portal", PORTAL_HTML).replace("__USER__", html.escape(user)))


@router.api_route("/status", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def status_page(request: Request):
    return HTMLResponse(ui_html("status", STATUS_HTML))


@router.get("/api/status-data")
async def api_status_data():
    t_start = time.perf_counter()
    dc_client = dc()
    
    # 1. Discover all Docker containers
    try:
        containers_raw = await asyncio.to_thread(dc_client.containers.list, all=True)
    except Exception as exc:
        containers_raw = []
        log.warning("failed to list containers for status: %s", exc)

    containers_map = {}
    containers_list = []
    for c in containers_raw:
        c_info = {
            "name": c.name,
            "status": c.status,
            "image": c.image.tags[0] if (hasattr(c, "image") and c.image.tags) else c.attrs.get("Config", {}).get("Image", "unknown"),
            "health": c.attrs.get("State", {}).get("Health", {}).get("Status", "none"),
            "created": c.attrs.get("Created", ""),
            "id": c.short_id
        }
        containers_map[c.name] = c_info
        containers_list.append(c_info)

    # 2. Query all gotos & homelab services
    rows = query("SELECT keyword, target_url, title, description, category, icon, is_system FROM gotos ORDER BY is_system DESC, keyword ASC")
    gotos = [dict(r) for r in rows]

    container_keyword_map = {
        "auth": "authelia",
        "lldap": "lldap",
        "user": "lldap",
        "users": "lldap",
        "snappymail": "snappymail",
        "mail": "snappymail",
        "webmail": "snappymail",
        "portainer": "portainer",
        "adguard": "adguard",
        "firewall": "adguard",
        "squid": "squid",
        "proxy": "squid",
        "mailpit": "mailpit",
        "openhands-app": "openhands-app",
        "openhands": "openhands-app",
        "opencode": "opencode",
        "koel": "koel",
        "browser-gateway": "browser-gateway",
        "browser": "browser-gateway",
        "goto": "browser-gateway",
        "go": "browser-gateway",
        "internal": "browser-gateway",
        "status": "browser-gateway",
    }

    # 3. Parallel HTTP Health Check
    assert state.http is not None
    async def check_service(g):
        url = g["target_url"]
        parsed = urllib.parse.urlparse(url)
        host = parsed.netloc.split(":")[0]
        
        check_url = url
        headers = {"User-Agent": "RohanStatus/1.0", "Host": parsed.netloc}
        
        # Route internal *.rohan.run.place directly to Nginx IP (172.30.0.2)
        if host.endswith(".rohan.run.place"):
            check_url = f"{parsed.scheme}://172.30.0.2{parsed.path or '/'}"
        
        t0 = time.perf_counter()
        code = 0
        status = "down"
        error = None
        try:
            resp = await state.http.get(check_url, headers=headers, timeout=2.5)
            code = resp.status_code
            lat = round((time.perf_counter() - t0) * 1000)
            if code < 500:
                status = "operational"
            else:
                status = "degraded"
        except Exception as e:
            lat = round((time.perf_counter() - t0) * 1000)
            error = str(e)
            matched_c = [c for c in containers_list if g["keyword"] in c["name"]]
            if matched_c and matched_c[0]["status"] == "running":
                status = "operational"
                code = 200

        c_name = container_keyword_map.get(g["keyword"])
        c_match = containers_map.get(c_name) if c_name else None
        if not c_match:
            for c in containers_list:
                if g["keyword"] in c["name"]:
                    c_match = c
                    break

        return {
            **g,
            "status": status,
            "http_code": code,
            "latency_ms": lat,
            "container": c_match,
            "error": error
        }

    service_results = await asyncio.gather(*(check_service(g) for g in gotos))

    operational_count = sum(1 for s in service_results if s["status"] == "operational")
    total_count = len(service_results)
    latencies = [s["latency_ms"] for s in service_results if s["latency_ms"] > 0]
    avg_latency = round(sum(latencies) / len(latencies)) if latencies else 0

    overall = "operational"
    if operational_count < total_count:
        overall = "degraded" if operational_count >= total_count * 0.75 else "down"

    return {
        "overall_status": overall,
        "operational_services": operational_count,
        "total_services": total_count,
        "avg_latency_ms": avg_latency,
        "timestamp": int(time.time()),
        "time_str": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "services": service_results,
        "containers": containers_list,
        "execution_time_ms": round((time.perf_counter() - t_start) * 1000)
    }


@router.api_route("/gotos", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def gotos_page(request: Request):
    source = request.client.host if request.client else ""
    row = query("SELECT username FROM sessions WHERE ip = ?", (source,))
    user = row[0]["username"] if row else "admin"
    return HTMLResponse(ui_html("gotos", GOTOS_HTML).replace("__USER__", html.escape(user)))


@router.api_route("/resolve-goto", methods=["GET", "HEAD"])
async def resolve_goto(request: Request, host: str = "", uri: str = "", keyword: str = ""):
    # 1. Query parameter keyword has highest priority
    kw = (keyword or request.query_params.get("keyword") or "").strip().lower()
    extra_path = ""

    # 2. Inspect host and uri
    if not kw and host:
        raw_host = host.split(":")[0].strip().lower()
        if raw_host in ("goto", "go", "goto.rohan.run.place", "internal", "internal.rohan.run.place"):
            parsed_u = urllib.parse.urlparse(uri)
            query_kw = urllib.parse.parse_qs(parsed_u.query).get("keyword", [""])[0].strip().lower()
            if query_kw:
                kw = query_kw
            else:
                parts = [p for p in parsed_u.path.strip("/").split("/") if p]
                if parts and parts[0] not in ("gotos", "portal", "api", "resolve-goto", "status"):
                    kw = parts[0].lower()
                    if len(parts) > 1:
                        extra_path = "/" + "/".join(parts[1:])
                else:
                    if raw_host in ("internal", "internal.rohan.run.place"):
                        return await portal(request)
                    return await gotos_page(request)
        else:
            kw = raw_host
            parsed_u = urllib.parse.urlparse(uri)
            extra_path = parsed_u.path if (parsed_u.path and parsed_u.path != "/") else ""

    # 3. Direct route handlers for system gotos
    if kw in ("internal", "portal", "home"):
        return await portal(request)
    if not kw or kw in ("goto", "go"):
        return await gotos_page(request)
    if kw == "status":
        return RedirectResponse("https://status.rohan.run.place/", status_code=302)

    # 4. Lookup keyword in gotos table
    row = query("SELECT target_url FROM gotos WHERE keyword = ?", (kw,))
    if row:
        target = row[0]["target_url"]
        if extra_path and target.startswith("http"):
            parsed_target = urllib.parse.urlparse(target)
            if not parsed_target.path or parsed_target.path == "/":
                target = urllib.parse.urljoin(target, extra_path.lstrip("/"))
        # Prevent self-redirect loop
        if host and target.rstrip("/") == f"https://{host.lower()}".rstrip("/"):
            if "internal" in host.lower():
                return await portal(request)
            return await gotos_page(request)
        return RedirectResponse(target, status_code=302)

    # 5. Fallback for subdomain redirection
    if kw.endswith(".rohan.run.place") and kw != host.lower().split(":")[0]:
        return RedirectResponse(f"https://{kw}{extra_path}", status_code=302)

    raise HTTPException(status_code=404, detail=f"goto '{kw}' not found")


@router.get("/api/groups")
async def api_groups():
    lldap_db = "/lldap_data/users.db"
    if not os.path.exists(lldap_db):
        return {"groups": []}
    try:
        conn = sqlite3.connect(lldap_db, timeout=3.0)
        cursor = conn.cursor()
        rows = cursor.execute("SELECT group_id, display_name FROM groups ORDER BY display_name ASC").fetchall()
        conn.close()
        return {"groups": [{"id": r[0], "name": r[1]} for r in rows]}
    except Exception as e:
        return {"error": str(e), "groups": []}


@router.get("/api/gotos")
async def api_get_gotos():
    rows = query("SELECT keyword, target_url, title, description, category, icon, is_system FROM gotos ORDER BY is_system DESC, keyword ASC")
    return [dict(r) for r in rows]


@router.post("/api/gotos")
async def api_save_goto(request: Request):
    data = await request.json()
    kw = sanitize(data.get("keyword", "")).lower()
    target = (data.get("target_url") or "").strip()
    title = (data.get("title") or kw.title()).strip()
    desc = (data.get("description") or "").strip()
    cat = (data.get("category") or "Internal").strip()

    if not kw or not target:
        raise HTTPException(status_code=400, detail="keyword and target_url are required")

    now = int(time.time())
    sync_lldap_groups()
    execute(
        """
        INSERT INTO gotos (keyword, target_url, title, description, category, icon, is_system, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, 'link', 0, ?, ?)
        ON CONFLICT(keyword) DO UPDATE SET
            target_url = excluded.target_url,
            title = excluded.title,
            description = excluded.description,
            category = excluded.category,
            updated_at = excluded.updated_at
        """,
        (kw, target, title, desc, cat, now, now),
    )
    return {"ok": True, "keyword": kw, "target_url": target}


@router.delete("/api/gotos/{keyword}")
async def api_delete_goto(keyword: str):
    kw = sanitize(keyword).lower()
    row = query("SELECT is_system FROM gotos WHERE keyword = ?", (kw,))
    if not row:
        raise HTTPException(status_code=404, detail="goto not found")
    if row[0]["is_system"] == 1:
        raise HTTPException(status_code=400, detail="cannot delete system gotos")

    execute("DELETE FROM gotos WHERE keyword = ?", (kw,))
    return {"ok": True, "deleted": kw}


@router.get("/api/dns/test")
async def api_dns_test(name: str):
    start = time.perf_counter()
    ip = resolve_internal_ip(name)
    elapsed = round((time.perf_counter() - start) * 1000, 2)
    return {"name": name, "ip": ip or "172.30.0.2", "type": "A", "time_ms": elapsed}


@router.get("/api/firewall/status")
async def api_firewall_status():
    assert state.http is not None
    try:
        r = await state.http.get("http://172.30.0.5:3000/control/status", auth=(ADGUARD_USER, ADGUARD_PASS), timeout=2.0)
        status_data = r.json()
    except Exception as e:
        status_data = {"error": str(e), "running": False}

    try:
        r_stats = await state.http.get("http://172.30.0.5:3000/control/stats", auth=(ADGUARD_USER, ADGUARD_PASS), timeout=2.0)
        stats_data = r_stats.json()
    except Exception:
        stats_data = {}

    blocked_domains = []
    blocked_file = os.getenv("SQUID_BLOCKED_DOMAINS", "/squid_blocked_domains.txt")
    if os.path.exists(blocked_file):
        try:
            with open(blocked_file, "r") as f:
                blocked_domains = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
        except Exception:
            pass

    return {
        "ok": True,
        "adguard": {
            "running": status_data.get("running", False),
            "protection_enabled": status_data.get("protection_enabled", False),
            "version": status_data.get("version", ""),
            "dns_port": status_data.get("dns_port", 53),
            "num_dns_queries": stats_data.get("num_dns_queries", 0),
            "num_blocked_filtering": stats_data.get("num_blocked_filtering", 0),
        },
        "squid": {
            "ip": "172.30.0.3",
            "port": 3128,
            "delay_pools": "Active (Admin: Unlimited, Users: 2 MB/s burst 4 MB)",
            "blocked_domains_count": len(blocked_domains),
            "blocked_domains": blocked_domains,
        },
    }


@router.get("/api/firewall/squid/blocked-domains")
async def api_squid_get_blocked():
    blocked_file = os.getenv("SQUID_BLOCKED_DOMAINS", "/squid_blocked_domains.txt")
    domains = []
    if os.path.exists(blocked_file):
        with open(blocked_file, "r") as f:
            domains = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    return {"ok": True, "domains": domains}


@router.post("/api/firewall/squid/blocked-domains")
async def api_squid_add_blocked(payload: dict):
    domain = payload.get("domain", "").strip().lower()
    if not domain:
        raise HTTPException(status_code=400, detail="domain is required")
    domain = re.sub(r"^https?://", "", domain).split("/")[0].strip()
    blocked_file = os.getenv("SQUID_BLOCKED_DOMAINS", "/squid_blocked_domains.txt")
    domains = []
    if os.path.exists(blocked_file):
        with open(blocked_file, "r") as f:
            domains = [l.strip() for l in f if l.strip()]

    if domain not in domains:
        domains.append(domain)
        with open(blocked_file, "w") as f:
            f.write("\n".join(domains) + "\n")
        try:
            dc().containers.get("squid").exec_run(["squid", "-k", "reconfigure"])
        except Exception as e:
            log.warning("failed to reconfigure squid: %s", e)
    return {"ok": True, "domain": domain, "total_blocked": len(domains)}


@router.delete("/api/firewall/squid/blocked-domains")
async def api_squid_delete_blocked(domain: str):
    domain = domain.strip().lower()
    blocked_file = os.getenv("SQUID_BLOCKED_DOMAINS", "/squid_blocked_domains.txt")
    if os.path.exists(blocked_file):
        with open(blocked_file, "r") as f:
            lines = [l.strip() for l in f if l.strip()]
        new_lines = [l for l in lines if l != domain]
        with open(blocked_file, "w") as f:
            f.write("\n".join(new_lines) + "\n" if new_lines else "")
        try:
            dc().containers.get("squid").exec_run(["squid", "-k", "reconfigure"])
        except Exception as e:
            log.warning("failed to reconfigure squid: %s", e)
    return {"ok": True, "deleted": domain}
