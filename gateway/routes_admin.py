"""Admin offboarding, legal hold, network policy, and AdGuard filtering endpoints."""
from __future__ import annotations

from docker.errors import NotFound
from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from fastapi.responses import HTMLResponse
from typing import List
from typing import Optional
import asyncio
import html
import httpx
import os
import sqlite3
import time
import urllib.parse

from .config import load_template, ui_html
from .config import ADGUARD_PASS, ADGUARD_USER, ADMIN_IPS_FILE, ADULT_EXEMPT_IPS_FILE, LLDAP_DB_PATH, OFFBOARD_DEFAULT_RETENTION_DAYS, PROFILES_DIR, SQUID_CONTAINER, SQUID_USERS_DIR, log
from .db import execute, query
from .shares import invalidate_token_sync
from .sessions import _loop_stats, dc, sanitize
from .identity import _audit, lldap_users, offboarding_row, require_admin

router = APIRouter()

OFFBOARDING_HTML = load_template("offboarding.html")

def _container_state(user: str) -> str:
    try:
        container = dc().containers.get(f"ff-{user}")
        container.reload()
        return container.status
    except NotFound:
        return "absent"
    except Exception:
        return "unknown"


def _write_if_changed(path: str, body: str) -> bool:
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                if handle.read() == body:
                    return False
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.chmod(path, 0o644)
        return True
    except OSError as exc:
        log.warning("could not write %s: %s", path, exc)
        return False


def _reconfigure_squid() -> None:
    try:
        dc().containers.get(SQUID_CONTAINER).exec_run(["squid", "-k", "reconfigure"])
    except Exception as exc:
        log.warning("squid reload failed: %s", exc)


def render_policy_ips(reload_squid: bool = True) -> dict:
    """Regenerate IP-based Squid ACLs from the live username -> IP map.

    Policy is stored per username; the address is only a rendering detail.
    Users who are disabled or no longer exist in LLDAP are excluded, so a
    recycled address cannot inherit their admin pool or adult exemption.
    """
    lldap = lldap_users()
    known = {u.lower() for u in lldap} if lldap is not None else None
    rows = query(
        """
        SELECT s.username, s.ip, s.groups,
               COALESCE(o.state, 'active') AS state,
               COALESCE(n.adult_exempt, 0) AS adult_exempt
        FROM sessions s
        LEFT JOIN offboarding o ON o.username = s.username
        LEFT JOIN network_policy n ON n.username = s.username
        """
    )
    admin_ips, adult_ips = [], []
    for row in rows:
        if (row["state"] or "active") == "disabled" or not row["ip"]:
            continue
        if known is not None and row["username"].lower() not in known:
            continue
        groups = {g.strip().lower() for g in (row["groups"] or "").split(",") if g.strip()}
        if row["username"] == "admin" or groups & {"admins", "lldap_admin"}:
            admin_ips.append(row["ip"])
        if row["adult_exempt"]:
            adult_ips.append(row["ip"])

    admin_ips = sorted(set(admin_ips))
    adult_ips = sorted(set(adult_ips))
    changed = _write_if_changed(ADMIN_IPS_FILE, "\n".join(admin_ips) + ("\n" if admin_ips else ""))
    changed |= _write_if_changed(ADULT_EXEMPT_IPS_FILE, "\n".join(adult_ips) + ("\n" if adult_ips else ""))
    if changed and reload_squid:
        _reconfigure_squid()
    return {"admin_ips": admin_ips, "adult_exempt_ips": adult_ips, "changed": changed}


def sync_adguard_clients() -> dict:
    """Keep AdGuard clients aligned with the live username -> IP map."""
    if not (ADGUARD_USER and ADGUARD_PASS):
        return {"ok": False, "reason": "adguard credentials not configured"}
    base = "http://172.30.0.5:3000"
    auth = (ADGUARD_USER, ADGUARD_PASS)
    result = {"updated": [], "added": [], "removed": [], "errors": []}
    try:
        with httpx.Client(timeout=6.0) as client:
            response = client.get(f"{base}/control/clients", auth=auth)
            response.raise_for_status()
            clients = response.json().get("clients", [])
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}

    by_name = {c.get("name"): c for c in clients if c.get("name")}
    lldap = lldap_users()
    known = {u.lower() for u in lldap} if lldap is not None else None
    rows = query(
        """
        SELECT s.username, s.ip, s.display_name,
               COALESCE(o.state, 'active') AS state,
               COALESCE(n.safe_search_exempt, 0) AS safe_search_exempt
        FROM sessions s
        LEFT JOIN offboarding o ON o.username = s.username
        LEFT JOIN network_policy n ON n.username = s.username
        """
    )
    active_ips = set()
    try:
        with httpx.Client(timeout=6.0) as client:
            for row in rows:
                user = row["username"]
                if (row["state"] or "active") == "disabled" or not row["ip"]:
                    continue
                if known is not None and user.lower() not in known:
                    continue
                ip = row["ip"]
                active_ips.add(ip)
                name = f"{row['display_name'] or user.title()} Browser"
                existing = by_name.get(name)
                if existing is None:
                    for candidate in clients:
                        if ip in (candidate.get("ids") or []):
                            existing = candidate
                            name = candidate.get("name") or name
                            break
                body = {
                    "name": name,
                    "ids": [ip],
                    "use_global_settings": not bool(row["safe_search_exempt"]),
                    "filtering_enabled": True,
                    "parental_enabled": False,
                    "safebrowsing_enabled": True,
                    "safe_search": {
                        "enabled": False, "bing": False, "duckduckgo": False,
                        "ecosia": False, "google": False, "pixabay": False,
                        "yandex": False, "youtube": False,
                    },
                    "blocked_services": [],
                    "use_global_blocked_services": True,
                    "tags": (existing or {}).get("tags") or [],
                }
                try:
                    if existing is None:
                        client.post(f"{base}/control/clients/add", auth=auth, json=body)
                        result["added"].append(name)
                    else:
                        client.post(f"{base}/control/clients/update", auth=auth, json={"name": name, "data": body})
                        result["updated"].append(name)
                except Exception as exc:
                    result["errors"].append(f"{name}: {exc}")

            disabled = {
                row["username"].lower()
                for row in query("SELECT username FROM offboarding WHERE state = 'disabled'")
            }
            for name, candidate in by_name.items():
                if not name.endswith(" Browser"):
                    continue
                ids = candidate.get("ids") or []
                if not ids or any(ip in active_ips for ip in ids):
                    continue
                owner = name[:-len(" Browser")].strip().lower()
                if owner not in disabled:
                    continue
                try:
                    client.post(f"{base}/control/clients/delete", auth=auth, json={"name": name})
                    result["removed"].append(name)
                except Exception as exc:
                    result["errors"].append(f"delete {name}: {exc}")
    except Exception as exc:
        result["errors"].append(str(exc))
    result["ok"] = not result["errors"]
    return result


async def policy_warmup() -> None:
    try:
        await asyncio.to_thread(render_policy_ips)
        await asyncio.to_thread(sync_adguard_clients)
    except Exception as exc:
        log.warning("policy warmup failed: %s", exc)


def reconcile_report() -> dict:
    lldap = lldap_users()
    known = lldap or set()
    sessions = {row["username"]: dict(row) for row in query("SELECT * FROM sessions")}
    offboard = {row["username"]: dict(row) for row in query("SELECT * FROM offboarding")}
    containers = {}
    try:
        for container in dc().containers.list(all=True):
            if container.name.startswith("ff-"):
                containers[container.name[3:]] = container.status
    except Exception:
        containers = {}
    volumes = set()
    try:
        for volume in dc().volumes.list():
            if volume.name.startswith("ff-") and volume.name.endswith("-config"):
                volumes.add(volume.name[3:-len("-config")])
    except Exception:
        volumes = set()
    profiles = set(os.listdir(PROFILES_DIR)) if os.path.isdir(PROFILES_DIR) else set()
    squid = {
        name[:-len(".conf")]
        for name in os.listdir(SQUID_USERS_DIR)
        if name.endswith(".conf")
    } if os.path.isdir(SQUID_USERS_DIR) else set()

    def orphan(items):
        return sorted(item for item in items if item not in known)

    return {
        "lldap_available": lldap is not None,
        "lldap_users": sorted(known),
        "orphans": {
            "sessions": orphan(sessions),
            "containers": orphan(containers),
            "volumes": orphan(volumes),
            "profiles": orphan(profiles),
            "squid_acls": orphan(squid),
        },
        "without_session": sorted(user for user in known if user not in sessions),
        "disabled": sorted(user for user, row in offboard.items() if row.get("state") == "disabled"),
        "released_ips": [dict(row) for row in query("SELECT * FROM released_ips ORDER BY released_at DESC")],
    }


async def reconcile_loop() -> None:
    while True:
        try:
            await asyncio.sleep(600)
            t0 = time.perf_counter()
            report = await asyncio.to_thread(reconcile_report)
            orphans = {key: value for key, value in report.get("orphans", {}).items() if value}
            _loop_stats["gateway-offboard-reconcile"].update({
                "last_run_ts": int(time.time()),
                "last_status": "ok",
                "duration_ms": round((time.perf_counter() - t0) * 1000),
                "detail": f"orphans={sum(len(v) for v in orphans.values())}",
            })
            if orphans:
                log.warning("offboarding reconcile: orphans=%s", orphans)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            _loop_stats["gateway-offboard-reconcile"].update({
                "last_run_ts": int(time.time()),
                "last_status": "failed",
                "detail": str(exc)[:200],
            })
            log.warning("reconcile error: %s", exc)


def _manifest(user: str) -> dict:
    from .routes_whoami import _decode_lldap_attr
    from .routes_whoami import _dynamic_lldap_role
    row = offboarding_row(user)
    session_rows = query("SELECT username, ip, container, groups, last_seen FROM sessions WHERE username = ?", (user,))
    session = dict(session_rows[0]) if session_rows else None
    ip = (session or {}).get("ip")
    volume = f"ff-{user}-config"
    try:
        dc().volumes.get(volume)
        has_volume = True
    except Exception:
        has_volume = False
    profile_path = os.path.join(PROFILES_DIR, user)
    squid_path = os.path.join(SQUID_USERS_DIR, f"{user}.conf")
    quarantine = None
    if ip:
        rows = query("SELECT * FROM released_ips WHERE ip = ?", (ip,))
        quarantine = dict(rows[0]) if rows else None
    lldap_rec = None
    if os.path.exists(LLDAP_DB_PATH):
        try:
            lc = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True)
            lc.row_factory = sqlite3.Row
            ur = lc.execute("SELECT user_id, email, display_name, creation_date FROM users WHERE user_id=?", (user,)).fetchone()
            if ur:
                attrs = {}
                for an, av in lc.execute("SELECT user_attribute_name, user_attribute_value FROM user_attributes WHERE user_attribute_user_id=?", (user,)):
                    if an != "avatar":
                        attrs[an] = _decode_lldap_attr(av).decode("utf-8", errors="ignore").strip()
                grps = [r[0] for r in lc.execute("SELECT g.display_name FROM memberships m JOIN groups g ON g.group_id=m.group_id WHERE m.user_id=? ORDER BY g.display_name", (user,))]
                lldap_rec = {
                    "email": ur["email"],
                    "display_name": ur["display_name"],
                    "first_name": attrs.get("first_name", ""),
                    "last_name": attrs.get("last_name", ""),
                    "role": _dynamic_lldap_role(grps, attrs.get("persona", ""), attrs.get("role", "")),
                    "persona": attrs.get("persona", ""),
                    "groups": grps,
                    "creation_date": ur["creation_date"],
                }
            lc.close()
        except Exception:
            pass
    return {
        "user": user,
        "lldap": lldap_rec,
        "state": row["state"],
        "session": session,
        "container": {"name": f"ff-{user}", "state": _container_state(user)},
        "volume": {"name": volume, "exists": has_volume},
        "profile": {"path": profile_path, "exists": os.path.isdir(profile_path)},
        "squid_acl": {"path": squid_path, "exists": os.path.exists(squid_path)},
        "ip_quarantine": quarantine,
        "retention_days": row["retention_days"],
        "legal_hold": bool(row["legal_hold"]),
        "actions": [
            "stop container",
            "block SSO at the gateway",
            "clear the stored Authelia cookie",
            "quarantine the IP",
            "scrub Squid and AdGuard policy",
        ],
        "note": "Phase 1 keeps all data. Encrypted export and purge are Phase 2.",
    }


def disable_user(user: str, actor: str, reason: str, retention_days: int, legal_hold: bool, dry_run: bool) -> dict:
    from .routes_authz import workspace_container
    manifest = _manifest(user)
    if dry_run:
        return {"ok": True, "dry_run": True, "manifest": manifest}
    now = int(time.time())
    execute(
        """
        INSERT INTO offboarding (username, state, reason, actor, created_at, updated_at, retention_days, legal_hold)
        VALUES (?, 'disabled', ?, ?, ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
            state = 'disabled', reason = excluded.reason, actor = excluded.actor,
            updated_at = excluded.updated_at, retention_days = excluded.retention_days,
            legal_hold = excluded.legal_hold
        """,
        (user, reason, actor, now, now, retention_days, 1 if legal_hold else 0),
    )
    container = workspace_container(user)
    if container is not None:
        try:
            container.reload()
            if container.status == "paused":
                container.unpause()
            if container.status in ("running", "paused"):
                container.stop(timeout=15)
        except Exception as exc:
            log.warning("offboard stop failed for %s: %s", user, exc)
    # Public share links die with the account, not only with the container.
    execute(
        "UPDATE shares SET revoked_at = ? WHERE owner = ? AND revoked_at IS NULL",
        (now, user),
    )
    invalidate_token_sync(user)
    session_rows = query("SELECT ip FROM sessions WHERE username = ?", (user,))
    ip = session_rows[0]["ip"] if session_rows else None
    if ip:
        hold_until = 0 if legal_hold else now + max(retention_days, 0) * 86400
        execute(
            "INSERT INTO released_ips (ip, username, released_at, hold_until) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(ip) DO UPDATE SET username = excluded.username, released_at = excluded.released_at, hold_until = excluded.hold_until",
            (ip, user, now, hold_until),
        )
    execute("UPDATE sessions SET authelia_cookie = '' WHERE username = ?", (user,))
    policy = render_policy_ips()
    adguard = sync_adguard_clients()
    detail = f"reason={reason!r} retention_days={retention_days} legal_hold={legal_hold} ip={ip} policy={policy} adguard={adguard}"
    _audit(actor, user, "disable", detail)
    return {"ok": True, "state": "disabled", "manifest": manifest, "policy": policy, "adguard": adguard}


def enable_user(user: str, actor: str, reason: str) -> dict:
    now = int(time.time())
    execute(
        """
        INSERT INTO offboarding (username, state, reason, actor, created_at, updated_at)
        VALUES (?, 'active', ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET state = 'active', reason = excluded.reason,
            actor = excluded.actor, updated_at = excluded.updated_at
        """,
        (user, reason, actor, now, now),
    )
    session_rows = query("SELECT ip FROM sessions WHERE username = ?", (user,))
    if session_rows and session_rows[0]["ip"]:
        execute("DELETE FROM released_ips WHERE ip = ?", (session_rows[0]["ip"],))
    policy = render_policy_ips()
    adguard = sync_adguard_clients()
    _audit(actor, user, "enable", f"reason={reason!r} policy={policy}")
    return {"ok": True, "state": "active", "policy": policy, "adguard": adguard}


def set_legal_hold(user: str, actor: str, legal_hold: bool, retention_days: Optional[int] = None) -> dict:
    row = offboarding_row(user)
    days = retention_days if retention_days is not None else row["retention_days"]
    now = int(time.time())
    execute(
        """
        INSERT INTO offboarding (username, state, updated_at, retention_days, legal_hold)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET updated_at = excluded.updated_at,
            retention_days = excluded.retention_days, legal_hold = excluded.legal_hold
        """,
        (user, row["state"], now, days, 1 if legal_hold else 0),
    )
    session_rows = query("SELECT ip FROM sessions WHERE username = ?", (user,))
    if session_rows and session_rows[0]["ip"]:
        hold_until = 0 if legal_hold else now + max(days, 0) * 86400
        execute("UPDATE released_ips SET hold_until = ? WHERE ip = ?", (hold_until, session_rows[0]["ip"]))
    _audit(actor, user, "legal_hold", f"legal_hold={legal_hold} retention_days={days}")
    return {"ok": True, "user": user, "legal_hold": legal_hold, "retention_days": days}


def set_network_policy(user: str, actor: str, adult_exempt: bool, safe_search_exempt: bool) -> dict:
    execute(
        """
        INSERT INTO network_policy (username, adult_exempt, safe_search_exempt, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET adult_exempt = excluded.adult_exempt,
            safe_search_exempt = excluded.safe_search_exempt, updated_at = excluded.updated_at
        """,
        (user, 1 if adult_exempt else 0, 1 if safe_search_exempt else 0, int(time.time())),
    )
    policy = render_policy_ips()
    adguard = sync_adguard_clients()
    _audit(actor, user, "network_policy", f"adult_exempt={adult_exempt} safe_search_exempt={safe_search_exempt}")
    return {"ok": True, "adult_exempt": adult_exempt, "safe_search_exempt": safe_search_exempt, "policy": policy, "adguard": adguard}


def adguard_filtering() -> dict:
    """Read the global safe-search / parental switches from AdGuard Home."""
    if not (ADGUARD_USER and ADGUARD_PASS):
        return {"ok": False, "reason": "adguard credentials not configured"}
    base = "http://172.30.0.5:3000"
    auth = (ADGUARD_USER, ADGUARD_PASS)
    try:
        with httpx.Client(timeout=6.0) as client:
            safe = client.get(f"{base}/control/safesearch/status", auth=auth)
            parental = client.get(f"{base}/control/parental/status", auth=auth)
        return {"ok": True, "safe_search": safe.json(), "parental": parental.json()}
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


@router.get("/admin/offboarding/api/filtering")
async def offboarding_filtering(request: Request):
    require_admin(request)
    return {"ok": True, "filtering": await asyncio.to_thread(adguard_filtering)}


@router.post("/admin/offboarding/api/filtering")
async def offboarding_filtering_set(payload: dict, request: Request):
    actor = require_admin(request)
    enabled = bool(payload.get("safe_search"))

    def apply() -> dict:
        base = "http://172.30.0.5:3000"
        auth = (ADGUARD_USER, ADGUARD_PASS)
        # AdGuard exposes two body-less endpoints; the request body is ignored,
        # so POSTing to /enable always turns it on.
        action = "enable" if enabled else "disable"
        with httpx.Client(timeout=8.0) as client:
            response = client.post(f"{base}/control/safesearch/{action}", auth=auth)
            response.raise_for_status()
        return adguard_filtering()

    result = await asyncio.to_thread(apply)
    _audit(actor, "*", "global_safe_search", f"enabled={enabled}")
    return {"ok": True, "safe_search": enabled, "filtering": result}


@router.get("/admin/offboarding", response_class=HTMLResponse)
async def offboarding_page(request: Request):
    try:
        require_admin(request)
    except HTTPException as exc:
        return HTMLResponse(
            f"<h1>{exc.status_code}</h1><p>{html.escape(str(exc.detail))}</p>",
            status_code=exc.status_code,
        )
    return HTMLResponse(ui_html("offboarding", OFFBOARDING_HTML))


@router.get("/admin/offboarding/api/avatar/{target_user}")
async def offboarding_user_avatar(target_user: str, request: Request):
    from .routes_whoami import _default_avatar_svg
    from .routes_whoami import _find_avatar_file
    from .routes_whoami import _lldap_avatar_bytes
    require_admin(request)
    u = sanitize(target_user) or target_user.strip()
    av = _find_avatar_file(u)
    if av:
        ext = os.path.splitext(av)[1].lower()
        mt = {".png": "image/png", ".webp": "image/webp", ".svg": "image/svg+xml"}.get(ext, "image/jpeg")
        with open(av, "rb") as f:
            return Response(content=f.read(), media_type=mt, headers={"Cache-Control": "private, max-age=300"})
    lldap_av = _lldap_avatar_bytes(u)
    if lldap_av:
        return Response(content=lldap_av[0], media_type=lldap_av[1], headers={"Cache-Control": "private, max-age=300"})
    return Response(content=_default_avatar_svg(u or "?"), media_type="image/svg+xml")


@router.get("/admin/offboarding/api/state")
async def offboarding_state(request: Request):
    from .routes_whoami import _decode_lldap_attr
    from .routes_whoami import _dynamic_lldap_role
    require_admin(request)
    sessions_map = {r["username"]: dict(r) for r in query("SELECT * FROM sessions")}
    offboard_map = {r["username"]: dict(r) for r in query("SELECT * FROM offboarding")}
    policy_map = {r["username"]: dict(r) for r in query("SELECT * FROM network_policy")}

    lldap_map = {}
    if os.path.exists(LLDAP_DB_PATH):
        try:
            lc = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True)
            lc.row_factory = sqlite3.Row
            attr_by_user = {}
            for an_row in lc.execute("SELECT user_attribute_user_id, user_attribute_name, user_attribute_value FROM user_attributes"):
                uid = an_row["user_attribute_user_id"]
                aname = an_row["user_attribute_name"]
                if aname == "avatar":
                    continue
                attr_by_user.setdefault(uid, {})[aname] = _decode_lldap_attr(an_row["user_attribute_value"]).decode("utf-8", errors="ignore").strip()
            grps_by_user = {}
            for gr_row in lc.execute(
                """
                SELECT m.user_id, g.display_name
                FROM memberships m
                JOIN groups g ON g.group_id = m.group_id
                ORDER BY (SELECT count(*) FROM memberships m2 WHERE m2.group_id = g.group_id) ASC, g.group_id ASC
                """
            ):
                grps_by_user.setdefault(gr_row["user_id"], []).append(gr_row["display_name"])
            for ur in lc.execute("SELECT user_id, email, display_name, creation_date FROM users ORDER BY user_id"):
                uid = ur["user_id"]
                ua = attr_by_user.get(uid, {})
                ug = grps_by_user.get(uid, [])
                fn = ua.get("first_name", "").strip()
                ln = ua.get("last_name", "").strip()
                full_name = f"{fn} {ln}".strip() or ur["display_name"] or uid
                role_txt = _dynamic_lldap_role(ug, ua.get("persona", ""), ua.get("role", ""))
                lldap_map[uid] = {
                    "email": ur["email"] or "",
                    "display_name": ur["display_name"] or uid,
                    "full_name": full_name,
                    "role": role_txt,
                    "groups": ug,
                    "creation_date": ur["creation_date"] or "",
                }
            lc.close()
        except Exception as exc:
            log.warning("offboarding lldap scan failed: %s", exc)

    all_usernames = sorted(set(lldap_map.keys()) | set(sessions_map.keys()) | set(offboard_map.keys()) | set(policy_map.keys()))
    # List running docker workspace containers once instead of N individual reloads
    container_states = {}
    try:
        for c in dc().containers.list(all=True):
            if c.name.startswith("ff-"):
                container_states[c.name[3:]] = c.status
    except Exception:
        pass

    users = []
    for uname in all_usernames:
        ll = lldap_map.get(uname)
        sess = sessions_map.get(uname) or {}
        off = offboard_map.get(uname) or {}
        pol = policy_map.get(uname) or {}
        groups = (ll or {}).get("groups") or [g.strip() for g in (sess.get("groups") or "").split(",") if g.strip()]
        gset = {g.lower() for g in groups}
        kind = "agent" if "agents" in gset else ("service" if "service-accounts" in gset else "human")
        users.append({
            "username": uname,
            "full_name": (ll or {}).get("full_name") or sess.get("display_name") or uname,
            "display_name": (ll or {}).get("display_name") or sess.get("display_name") or uname,
            "email": (ll or {}).get("email") or sess.get("email") or "",
            "role": (ll or {}).get("role") or "",
            "groups": groups,
            "kind": kind,
            "ip": sess.get("ip") or "",
            "has_session": bool(sess),
            "last_seen": sess.get("last_seen"),
            "container": container_states.get(uname, "absent"),
            "in_lldap": ll is not None,
            "state": off.get("state") or "active",
            "retention_days": int(off.get("retention_days") if off.get("retention_days") is not None else OFFBOARD_DEFAULT_RETENTION_DAYS),
            "legal_hold": int(off.get("legal_hold") or 0),
            "reason": off.get("reason") or "",
            "adult_exempt": int(pol.get("adult_exempt") or 0),
            "safe_search_exempt": int(pol.get("safe_search_exempt") or 0),
            "avatar_url": f"/admin/offboarding/api/avatar/{urllib.parse.quote(uname)}",
        })

    return {
        "ok": True,
        "users": users,
        "filtering": await asyncio.to_thread(adguard_filtering),
        "reconcile": reconcile_report(),
        "audit": [dict(row) for row in query("SELECT * FROM offboarding_audit ORDER BY id DESC LIMIT 100")],
    }


@router.get("/admin/offboarding/api/manifest/{user}")
async def offboarding_manifest(user: str, request: Request):
    require_admin(request)
    target = sanitize(user)
    if not target:
        raise HTTPException(status_code=400, detail="bad username")
    return {"ok": True, "manifest": _manifest(target)}


@router.post("/admin/offboarding/api/user/{user}")
async def offboarding_action(user: str, payload: dict, request: Request):
    actor = require_admin(request)
    target = sanitize(user)
    if not target:
        raise HTTPException(status_code=400, detail="bad username")
    mode = (payload.get("mode") or "").lower()
    reason = str(payload.get("reason") or "")[:500]
    retention = int(payload.get("retention_days") or OFFBOARD_DEFAULT_RETENTION_DAYS)
    legal_hold = bool(payload.get("legal_hold"))
    dry_run = bool(payload.get("dry_run"))
    if mode == "disable":
        return await asyncio.to_thread(disable_user, target, actor, reason, retention, legal_hold, dry_run)
    if mode == "enable":
        return await asyncio.to_thread(enable_user, target, actor, reason)
    raise HTTPException(status_code=400, detail="mode must be disable or enable (purge is phase 2)")


@router.post("/admin/offboarding/api/user/{user}/hold")
async def offboarding_hold(user: str, payload: dict, request: Request):
    actor = require_admin(request)
    target = sanitize(user)
    if not target:
        raise HTTPException(status_code=400, detail="bad username")
    days = payload.get("retention_days")
    return await asyncio.to_thread(
        set_legal_hold, target, actor, bool(payload.get("legal_hold")),
        int(days) if days is not None else None,
    )


@router.post("/admin/offboarding/api/user/{user}/policy")
async def offboarding_policy(user: str, payload: dict, request: Request):
    actor = require_admin(request)
    target = sanitize(user)
    if not target:
        raise HTTPException(status_code=400, detail="bad username")
    return await asyncio.to_thread(
        set_network_policy, target, actor,
        bool(payload.get("adult_exempt")),
        bool(payload.get("safe_search_exempt")),
    )


@router.get("/admin/offboarding/api/reconcile")
async def offboarding_reconcile(request: Request):
    require_admin(request)
    return {"ok": True, "reconcile": await asyncio.to_thread(reconcile_report)}
