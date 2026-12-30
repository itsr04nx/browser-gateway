"""LLDAP lookups, admin/SSO/workspace session identity, and offboarding state helpers."""
from __future__ import annotations

from fastapi import HTTPException
from fastapi import Request
from typing import Optional
import datetime
import os
import sqlite3
import time
import uuid

from . import state
from .config import AUTHELIA_URL, LLDAP_DB_PATH, NGINX_IP, NO_SELKIES_GROUPS, OFFBOARD_DEFAULT_RETENTION_DAYS, log
from .db import execute, query
from .sessions import sanitize

def check_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if origin and origin not in ("http://browser-gateway:8080", "http://goto:8080", "http://goto"):
        pass


def sync_lldap_groups():
    lldap_db = "/lldap_data/users.db"
    if not os.path.exists(lldap_db):
        return
    try:
        conn = sqlite3.connect(lldap_db, timeout=5.0)
        cursor = conn.cursor()
        existing_groups = {
            row[1].lower(): row[0]
            for row in cursor.execute("SELECT group_id, lowercase_display_name FROM groups")
        }

        rows = query("SELECT keyword FROM gotos")
        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
        for r in rows:
            kw = r["keyword"].lower()
            if kw not in existing_groups and kw not in ("go", "auth"):
                guid = str(uuid.uuid4())
                cursor.execute(
                    "INSERT INTO groups (display_name, creation_date, uuid, lowercase_display_name, modified_date) VALUES (?, ?, ?, ?, ?)",
                    (kw, now_str, guid, kw, now_str)
                )
                existing_groups[kw] = cursor.lastrowid

        # Do not hardcode privileged users here.  Group membership belongs in
        # LLDAP; re-granting it on every call survived user deletion.

        conn.commit()
        conn.close()
        log.info("LLDAP groups synchronized successfully")
    except Exception as e:
        log.warning("Could not sync LLDAP groups: %s", e)


def lldap_users() -> Optional[set]:
    try:
        conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True, timeout=5.0)
        try:
            return {row[0] for row in conn.execute("SELECT user_id FROM users")}
        finally:
            conn.close()
    except Exception:
        return None


def lldap_user_groups(user: str) -> set:
    try:
        conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True, timeout=5.0)
        try:
            return {
                row[0].lower()
                for row in conn.execute(
                    "SELECT g.lowercase_display_name FROM memberships m "
                    "JOIN groups g ON g.group_id = m.group_id "
                    "WHERE lower(m.user_id) = lower(?)",
                    (user,),
                )
            }
        finally:
            conn.close()
    except Exception:
        return set()


def no_selkies_workspace(user: str, groups_hdr: str = "") -> bool:
    names = {g.strip().lower() for g in (groups_hdr or "").split(",") if g.strip()}
    if names & NO_SELKIES_GROUPS:
        return True
    return bool(lldap_user_groups(user) & NO_SELKIES_GROUPS)


def lldap_user_exists(user: str) -> bool:
    users = lldap_users()
    if users is None:
        return True
    return user.lower() in {u.lower() for u in users}


def is_disabled(user: str) -> bool:
    try:
        row = query("SELECT state FROM offboarding WHERE username = ?", (user,))
    except Exception:
        return False
    return bool(row and row[0]["state"] == "disabled")


def offboarding_row(user: str) -> dict:
    row = query("SELECT * FROM offboarding WHERE username = ?", (user,))
    if row:
        return dict(row[0])
    return {
        "username": user,
        "state": "active",
        "reason": "",
        "actor": "",
        "created_at": None,
        "updated_at": None,
        "retention_days": OFFBOARD_DEFAULT_RETENTION_DAYS,
        "legal_hold": 0,
        "export_uri": "",
        "export_sha256": "",
        "notes": "",
    }


def _audit(actor: str, target: str, action: str, detail: str = "", result: str = "ok") -> None:
    try:
        execute(
            "INSERT INTO offboarding_audit (ts, actor, target, action, detail, result) VALUES (?, ?, ?, ?, ?, ?)",
            (int(time.time()), actor, target, action, detail[:2000], result),
        )
    except Exception as exc:
        log.warning("audit write failed: %s", exc)


async def _sso_identity(request: Request) -> tuple:
    """Resolve the caller from the Authelia session cookie.

    Hosts such as internal and goto do not forward Remote-User headers, so the
    portal admin checks read the SSO session instead.
    """
    if state.http is None:
        return "", ""
    host = request.headers.get("host") or "internal.rohan.run.place"
    forwarded = {
        "Cookie": request.headers.get("cookie", ""),
        "X-Original-URL": f"https://{host}/",
        "X-Original-Method": "GET",
        "X-Forwarded-Host": host,
    }
    try:
        resp = await state.http.get(
            f"{AUTHELIA_URL}/api/authz/auth-request", headers=forwarded, timeout=10
        )
    except Exception as exc:
        log.warning("authelia identity check failed: %s", exc)
        return "", ""
    if resp.status_code != 200:
        return "", ""
    return sanitize(resp.headers.get("remote-user", "")), resp.headers.get("remote-groups", "")


async def _identity(request: Request) -> tuple:
    user, groups = request_identity(request)
    if user:
        return user, groups
    ws = _workspace_session_for_request(request)
    if ws and not is_disabled(ws["username"]) and lldap_user_exists(ws["username"]):
        return ws["username"], ws["groups"]
    return await _sso_identity(request)


def request_identity(request: Request) -> tuple:
    """Resolve the caller without trusting headers from an untrusted peer."""
    source = request.client.host if request.client else ""
    # uvicorn must not rewrite the peer from X-Forwarded-For (see Dockerfile):
    # otherwise a public client address arrives here and Remote-User is
    # rejected.  Trust only loopback, the authelia network, and nginx itself.
    trusted = source in ("127.0.0.1", "::1") or source.startswith("172.18.") or source == NGINX_IP
    if trusted:
        header_user = sanitize(request.headers.get("remote-user", "") or "")
        if header_user:
            return header_user, (request.headers.get("remote-groups", "") or "")
    row = query("SELECT username, groups FROM sessions WHERE ip = ?", (source,))
    if row:
        return row[0]["username"], row[0]["groups"] or ""
    return "", ""


def _is_admin(user: str, groups: str) -> bool:
    names = {g.strip().lower() for g in (groups or "").split(",") if g.strip()}
    if not names and user:
        row = query("SELECT groups FROM sessions WHERE username = ?", (user,))
        if row:
            names = {g.strip().lower() for g in (row[0]["groups"] or "").split(",") if g.strip()}
    return user == "admin" or bool(names & {"admins", "lldap_admin"})


def require_admin(request: Request) -> str:
    user, groups = request_identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if not _is_admin(user, groups):
        raise HTTPException(status_code=403, detail="admins only")
    return user


OPENCODE_ALLOWED_GROUPS = {
    "admins", "opencode", "ai-dev-core", "service-accounts", "agents", "apps-all",
}


def _workspace_session_for_request(request: Request) -> Optional[dict]:
    """Return active workspace session info when the caller is inside a Selkies container."""
    source = request.client.host if request.client else ""
    trusted = source in ("127.0.0.1", "::1") or source.startswith("172.18.") or source == NGINX_IP
    client_ip = ""
    if trusted:
        client_ip = (request.headers.get("x-real-ip") or "").strip()
        if not client_ip:
            xff = (request.headers.get("x-forwarded-for") or "").strip()
            if xff:
                client_ip = xff.split(",")[0].strip()
    if not client_ip:
        client_ip = source
    if not client_ip.startswith("172.30.0."):
        return None
    row = query(
        "SELECT username, groups, display_name, email, authelia_cookie FROM sessions WHERE ip = ?",
        (client_ip,),
    )
    if not row:
        return None
    r = row[0]
    username = r["username"]
    return {
        "ip": client_ip,
        "username": username,
        "groups": r["groups"] or "admins,apps-all,ai-dev-core,browser",
        "display_name": r["display_name"] or username.title(),
        "email": r["email"] or f"{username}@rohan.run.place",
        "authelia_cookie": r["authelia_cookie"] or "",
    }


def _workspace_headers(ws: dict) -> dict:
    """Build nginx auth_request upstream identity headers for a workspace session."""
    headers = {
        "Remote-User": ws["username"],
        "Remote-Groups": ws["groups"],
        "Remote-Name": ws["display_name"],
        "Remote-Email": ws["email"],
        "X-Browser-Session": "active",
    }
    if ws["authelia_cookie"]:
        headers["X-Authelia-Session"] = ws["authelia_cookie"]
        headers["X-Authelia-Cookie"] = f"authelia_session={ws['authelia_cookie']}"
    return headers
