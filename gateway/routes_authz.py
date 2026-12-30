"""Nginx forward-auth (/internal/authz, /authorize), workspace controls, and shares API."""
from __future__ import annotations

from docker.errors import APIError
from docker.errors import NotFound
from fastapi import APIRouter
from fastapi import BackgroundTasks
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from fastapi.responses import JSONResponse
from fastapi.responses import RedirectResponse
from typing import Dict
from typing import Optional
import asyncio
import re
import secrets
import time
import urllib.parse

from . import state
from .config import ADMIN_TOKEN, ALLOWED_GROUPS, AUTHELIA_URL, NO_SELKIES_GROUPS, BLOCKED_PORTS, BROWSER_NET, INTERNAL_NET, MAX_SESSIONS, OPENCODE_FAIL_TTL, OPENCODE_OWNER, OPENCODE_PORT, OPENCODE_READY_TIMEOUT, OPENCODE_READY_TTL, SANDBOX_PREFIX, SHARE_ALLOWED_GROUPS, SHARE_DEFAULT_TTL, SHARE_MAX_TTL, SHARE_MIN_TTL, SHARE_SECRET, _opencode_executor, _opencode_fail_reason, _opencode_fail_until, _opencode_ready_ip, _opencode_ready_lock, _opencode_ready_until, log
from .db import CapacityError, execute, query
from .shares import SHARE_MODES, TokenSyncNotSecure, _share_audit, _touch_share, invalidate_token_sync, normalize_share_mode, owner_token, send_share_email, share_id_hash, share_url, sync_tokens
from .sessions import container_ip_on, dc, ensure_session, listening_ports, lock_for, recreate_container, running_sessions, sanitize, scope_of
from .identity import OPENCODE_ALLOWED_GROUPS, _workspace_headers, _workspace_session_for_request, check_origin, is_disabled, lldap_user_exists, no_selkies_workspace, request_identity

router = APIRouter()

@router.api_route("/internal/authz", methods=["GET", "HEAD", "POST"])
async def internal_authz(request: Request):
    assert state.http is not None

    ws = _workspace_session_for_request(request)
    if ws:
        if is_disabled(ws["username"]) or not lldap_user_exists(ws["username"]):
            return Response(
                status_code=403,
                content="Account disabled or removed.",
                media_type="text/plain",
            )

        # Check admin-only host protection
        target_host = (request.headers.get("x-forwarded-host") or "").split(":")[0].strip()
        if target_host in ("firewall.rohan.run.place", "firewall", "metrics.rohan.run.place", "metrics", "jobs.rohan.run.place",
    "db.rohan.run.place", "jobs", "opencode-host.rohan.run.place", "opencode-host"):
            group_list = [g.strip().lower() for g in ws["groups"].split(",")]
            if "admins" not in group_list:
                return Response(
                    status_code=403,
                    content="Admins only: access restricted to network administrators.",
                    media_type="text/plain",
                )

        execute("UPDATE sessions SET last_seen = ? WHERE ip = ?", (int(time.time()), ws["ip"]))
        return Response(status_code=200, headers=_workspace_headers(ws))

    skip = {
        "host", "content-length", "connection", "transfer-encoding", "keep-alive",
        "upgrade", "proxy-connection", "te", "trailer",
    }
    forwarded = {k: v for k, v in request.headers.items() if k.lower() not in skip}

    try:
        authelia_resp = await state.http.get(
            f"{AUTHELIA_URL}/api/authz/auth-request",
            headers=forwarded,
            timeout=10.0,
        )
        resp_headers = {}
        for k, v in authelia_resp.headers.items():
            if k.lower() not in ("content-length", "content-encoding", "transfer-encoding"):
                resp_headers[k] = v

        code = authelia_resp.status_code
        if code in (301, 302, 303, 307, 308):
            code = 401
        if code == 200:
            authelia_user = ""
            for key, value in resp_headers.items():
                if key.lower() == "remote-user":
                    authelia_user = (value or "").strip()
                    break
            if authelia_user and (is_disabled(authelia_user) or not lldap_user_exists(authelia_user)):
                return Response(
                    status_code=403,
                    content="Account disabled or removed.",
                    media_type="text/plain",
                )
        return Response(
            status_code=code,
            headers=resp_headers,
            content=authelia_resp.content,
        )
    except Exception as exc:
        log.warning("authelia forward error: %s", exc)
        return Response(status_code=503, content=f"Authelia unreachable: {exc}")


def _wait_tcp(host: str, port: int, timeout: float) -> bool:
    import socket

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(1)
    return False


def ensure_opencode_workspace() -> str:
    """Return the browser-net address of the workspace hosting OpenCode.

    Starts a stopped workspace, unpauses a paused one, then waits for the
    OpenCode web listener so the reverse proxy does not race a cold start.
    A short ready-cache avoids Docker API churn on the many requests a UI makes.

    Failure handling matters as much as the happy path: this runs on every
    authz subrequest, so a workspace whose listener is down must fail fast
    instead of holding the readiness lock (and a worker thread) for minutes.
    Successes and failures are both cached; concurrent callers never queue
    behind a slow probe.
    """
    global _opencode_ready_until, _opencode_ready_ip
    global _opencode_fail_until, _opencode_fail_reason

    def touch() -> None:
        execute(
            "UPDATE sessions SET last_seen = ? WHERE username = ?",
            (int(time.time()), OPENCODE_OWNER),
        )

    now = time.time()
    if now < _opencode_ready_until:
        touch()
        return _opencode_ready_ip
    if now < _opencode_fail_until:
        raise RuntimeError(_opencode_fail_reason or "opencode workspace unavailable")

    # Single-flight: never block a caller on another caller's probe. The losers
    # fail immediately and are retried after the negative cache expires.
    if not _opencode_ready_lock.acquire(blocking=False):
        raise RuntimeError("opencode workspace is starting")

    try:
        now = time.time()
        if now < _opencode_ready_until:
            touch()
            return _opencode_ready_ip
        if now < _opencode_fail_until:
            raise RuntimeError(_opencode_fail_reason or "opencode workspace unavailable")

        try:
            name = f"ff-{OPENCODE_OWNER}"
            try:
                container = dc().containers.get(name)
            except NotFound:
                raise RuntimeError(f"{name} does not exist")

            container.reload()
            try:
                if container.status == "paused":
                    log.info("opencode: unpausing %s", name)
                    container.unpause()
                elif container.status != "running":
                    if running_sessions() >= MAX_SESSIONS:
                        raise CapacityError("all browser slots are busy")
                    log.info("opencode: starting %s", name)
                    container.start()
            except APIError as exc:
                # A concurrent start/pause may win the race; the loop below verifies.
                log.warning("opencode: state change failed for %s: %s", name, exc)

            ip = ""
            for _ in range(90):
                container.reload()
                ip = container_ip_on(container, BROWSER_NET) or ""
                if container.status == "running" and ip:
                    break
                time.sleep(1)
            if not ip:
                raise RuntimeError("workspace has no browser-net address")

            if not _wait_tcp(ip, OPENCODE_PORT, OPENCODE_READY_TIMEOUT):
                raise RuntimeError("opencode web listener did not come up")
        except Exception as exc:
            _opencode_fail_until = time.time() + OPENCODE_FAIL_TTL
            _opencode_fail_reason = f"opencode workspace unavailable: {exc}"
            log.warning("opencode readiness failed for ff-%s: %s", OPENCODE_OWNER, exc)
            raise

        _opencode_ready_ip = ip
        _opencode_ready_until = time.time() + OPENCODE_READY_TTL
        _opencode_fail_until = 0.0
        _opencode_fail_reason = ""
        touch()
        return ip
    finally:
        _opencode_ready_lock.release()


@router.api_route("/internal/opencode-authz", methods=["GET", "HEAD", "POST"])
async def opencode_authz(request: Request):
    """Nginx auth subrequest for opencode.rohan.run.place.

    Auto-authorizes active Selkies workspace sessions by IP (keeping auth valid
    inside the workspace even if the Authelia 2FA cookie expired), and otherwise
    authenticates through Authelia. Keeps the shared workspace awake.
    """
    assert state.http is not None

    ws = _workspace_session_for_request(request)
    if ws:
        if is_disabled(ws["username"]) or not lldap_user_exists(ws["username"]):
            return Response(status_code=403, content="Account disabled or removed.")
        group_set = {g.strip().lower() for g in ws["groups"].split(",") if g.strip()}
        if not (group_set & OPENCODE_ALLOWED_GROUPS):
            return Response(status_code=403, content="Access denied.")
        try:
            await asyncio.get_running_loop().run_in_executor(
                _opencode_executor, ensure_opencode_workspace
            )
        except CapacityError as exc:
            log.info("opencode auth: capacity: %s", exc)
            return Response(status_code=503, content="all browser slots are busy")
        except Exception as exc:
            log.warning("opencode auth: workspace start failed: %s", exc)
            return Response(status_code=503, content="workspace unavailable")
        execute("UPDATE sessions SET last_seen = ? WHERE ip = ?", (int(time.time()), ws["ip"]))
        return Response(status_code=200, headers=_workspace_headers(ws))

    skip = {
        "host", "content-length", "connection", "transfer-encoding", "keep-alive",
        "upgrade", "proxy-connection", "te", "trailer",
    }
    forwarded = {k: v for k, v in request.headers.items() if k.lower() not in skip}

    try:
        resp = await state.http.get(
            f"{AUTHELIA_URL}/api/authz/auth-request",
            headers=forwarded,
            timeout=15.0,
        )
    except Exception as exc:
        log.warning("opencode auth: authelia unreachable: %s", exc)
        return Response(status_code=503, content="authelia unreachable")

    if resp.status_code != 200:
        code = resp.status_code
        if code in (301, 302, 303, 307, 308):
            code = 401
        return Response(status_code=code, content=resp.content)

    user = (resp.headers.get("remote-user") or "").strip()
    if not user:
        return Response(status_code=401)
    if is_disabled(user) or not lldap_user_exists(user):
        return Response(status_code=403, content="Account disabled or removed.")

    try:
        await asyncio.get_running_loop().run_in_executor(
            _opencode_executor, ensure_opencode_workspace
        )
    except CapacityError as exc:
        log.info("opencode auth: capacity: %s", exc)
        return Response(status_code=503, content="all browser slots are busy")
    except Exception as exc:
        log.warning("opencode auth: workspace start failed: %s", exc)
        return Response(status_code=503, content="workspace unavailable")

    return Response(
        status_code=200,
        headers={
            "Remote-User": user,
            "Remote-Groups": resp.headers.get("remote-groups", ""),
            "Remote-Name": resp.headers.get("remote-name", ""),
            "Remote-Email": resp.headers.get("remote-email", ""),
            "X-Authelia-Session": resp.headers.get("x-authelia-session", ""),
        },
    )


SHARE_HOST_RE = re.compile(r"^([0-9a-f]{32})\.share\.", re.IGNORECASE)


@router.get("/owner/connect")
async def owner_connect(request: Request):
    """Hand the signed-in owner a stable Selkies token for MyApps.

    Reached only through the SSO-gated nginx location.  The token travels in
    the query string, which is why MyApps uses a query-less access log and a
    no-referrer policy.
    """
    user, _groups = request_identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if is_disabled(user):
        raise HTTPException(status_code=403, detail="account disabled")
    try:
        token = owner_token(user)
    except TokenSyncNotSecure:
        raise HTTPException(status_code=503, detail="sharing is not configured")
    return RedirectResponse(
        url=f"/?token={token}",
        status_code=302,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


@router.api_route("/share/ping", methods=["GET", "HEAD"])
async def share_ping(request: Request):
    """Heartbeat from a public share page (take-control freshness)."""
    host = (
        request.headers.get("x-share-host")
        or request.headers.get("host")
        or ""
    ).split(":")[0].lower()
    match = SHARE_HOST_RE.match(host)
    if not match:
        return Response(status_code=404)
    share_id = match.group(1)
    id_hash = share_id_hash(share_id)
    rows = query("SELECT * FROM shares WHERE id_hash = ?", (id_hash,))
    if not rows:
        return Response(status_code=404)
    row = rows[0]
    now = int(time.time())
    if row["revoked_at"] or row["expires_at"] <= now:
        return Response(status_code=403)
    _touch_share(id_hash, request.client.host if request.client else "")
    if row["mk_control"]:
        owner = row["owner"]
        invalidate_token_sync(owner)
        try:
            await sync_tokens(owner, force=True)
        except TokenSyncNotSecure:
            pass
        except Exception as exc:
            log.debug("share ping sync for %s skipped: %s", owner, exc)
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@router.api_route("/share/authorize", methods=["GET", "HEAD"])
async def share_authorize(request: Request):
    """Public forward-auth for a share subdomain (no Authelia involved)."""
    host = (
        request.headers.get("x-share-host")
        or request.headers.get("host")
        or ""
    ).split(":")[0].lower()
    match = SHARE_HOST_RE.match(host)
    if not match:
        return Response(status_code=403)
    share_id = match.group(1)
    id_hash = share_id_hash(share_id)
    now = int(time.time())
    rows = query("SELECT * FROM shares WHERE id_hash = ?", (id_hash,))
    if not rows:
        return Response(status_code=403)
    row = rows[0]
    if row["revoked_at"] or row["expires_at"] <= now:
        return Response(status_code=403)
    owner = row["owner"]
    if is_disabled(owner) or not lldap_user_exists(owner):
        _share_audit(id_hash, owner, "guest", "deny", "owner unavailable",
                     request.client.host if request.client else "", "denied")
        return Response(status_code=403)

    srow = query("SELECT groups FROM sessions WHERE username = ?", (owner,))
    groups = (
        srow[0]["groups"] if srow and srow[0]["groups"]
        else "admins,apps-all,ai-dev-core,browser"
    )
    try:
        upstream = await ensure_session(owner, groups=groups)
    except CapacityError:
        return Response(status_code=429, content="all browser slots are busy")
    except PermissionError:
        return Response(status_code=403)
    except Exception as exc:
        log.warning("share session start failed for %s: %s", owner, exc)
        return Response(status_code=503)

    client_ip = request.client.host if request.client else ""
    original = request.headers.get("x-original-uri") or ""
    is_page = urllib.parse.urlsplit(original).path in ("", "/")
    # Touch first so a take-control link can be provisioned on the very page
    # load that opens it.
    _touch_share(id_hash, client_ip, count_use=is_page)
    invalidate_token_sync(owner)
    try:
        await sync_tokens(owner, force=is_page)
    except TokenSyncNotSecure as exc:
        log.warning("share token sync unavailable for %s: %s", owner, exc)
        return Response(status_code=503)
    if is_page:
        _share_audit(id_hash, owner, "guest", "open", f"mode={_share_mode_of(row)}", client_ip)
    return Response(
        status_code=200,
        headers={
            "X-Share-Upstream": upstream,
            "X-Share-Owner": owner,
            "X-Share-Mode": _share_mode_of(row),
        },
    )


@router.api_route(
    "/authorize",
    methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
)
async def authorize(request: Request):
    assert state.http is not None

    ws = _workspace_session_for_request(request)
    if ws:
        user = ws["username"]
        groups_hdr = ws["groups"]
        if is_disabled(user) or not lldap_user_exists(user):
            return Response(status_code=403)
        auth_cookie = ws["authelia_cookie"]
    else:
        forwarded = {}
        skip = {
            "host", "content-length", "connection", "transfer-encoding", "keep-alive",
            "upgrade", "proxy-connection", "te", "trailer",
        }
        for key, value in request.headers.items():
            if key.lower() not in skip:
                forwarded[key] = value

        try:
            response = await state.http.get(
                f"{AUTHELIA_URL}/api/authz/auth-request", headers=forwarded, timeout=15
            )
        except Exception as exc:
            log.warning("authelia unreachable: %s", exc)
            return Response(status_code=503, content="authelia unreachable")

        if response.status_code == 401:
            return Response(status_code=401)
        if response.status_code != 200:
            return Response(status_code=403)

        user = (response.headers.get("remote-user") or "").strip()
        groups_hdr = (response.headers.get("remote-groups") or "").strip()
        if not user:
            return Response(status_code=401)

        auth_cookie = request.cookies.get("authelia_session") or ""
        if not auth_cookie:
            raw_cookie = request.headers.get("cookie") or ""
            for part in raw_cookie.split(";"):
                if part.strip().startswith("authelia_session="):
                    auth_cookie = part.strip().split("=", 1)[1]
                    break

    groups = {
        group.strip().lower()
        for group in groups_hdr.split(",")
        if group.strip()
    }
    if groups & NO_SELKIES_GROUPS or no_selkies_workspace(user, groups_hdr):
        log.info("denied no-selkies %s groups=%s", user, sorted(groups))
        return Response(
            status_code=403,
            content="service and agent accounts do not get Selkies workspaces",
        )
    if not (groups & ALLOWED_GROUPS):
        log.info("denied %s groups=%s", user, sorted(groups))
        return Response(status_code=403)

    safe = sanitize(user)
    if not safe:
        return Response(status_code=403)

    try:
        upstream = await ensure_session(safe, groups=groups_hdr, authelia_cookie=auth_cookie)
    except CapacityError as exc:
        log.info("capacity reached for %s: %s", safe, exc)
        return Response(status_code=429, content="all browser slots are busy")
    except Exception as exc:
        log.exception("session start failed for %s", safe)
        return Response(status_code=503, content=f"could not start session: {exc}")

    try:
        await sync_tokens(safe)
    except TokenSyncNotSecure as exc:
        log.warning("secure-mode token sync unavailable for %s: %s", safe, exc)
        return Response(status_code=503, content="workspace secure mode is still starting")

    return Response(
        status_code=200,
        headers={
            "X-Browser-Upstream": upstream,
            "X-Browser-User": safe,
            "X-Browser-Groups": ",".join(sorted(groups)),
        },
    )


@router.get("/api/status")
async def status():
    rows = query("SELECT username, ip, container, created_at, last_seen FROM sessions")
    return {
        "max_sessions": MAX_SESSIONS,
        "allowed_groups": sorted(ALLOWED_GROUPS),
        "no_selkies_groups": sorted(NO_SELKIES_GROUPS),
        "sessions": [dict(row) for row in rows],
    }


WORKSPACE_ACTIONS = {"pause", "resume", "stop", "start", "restart"}


def workspace_container(user: str):
    try:
        return dc().containers.get(f"ff-{user}")
    except NotFound:
        return None


def workspace_state(container) -> str:
    if container is None:
        return "absent"
    try:
        container.reload()
    except Exception:
        pass
    return container.status


def _caller_groups(user: str, groups_hdr: str) -> set:
    groups = {
        g.strip().lower() for g in (groups_hdr or "").split(",") if g.strip()
    }
    if not groups:
        row = query("SELECT groups FROM sessions WHERE username = ?", (user,))
        if row and row[0]["groups"]:
            groups = {
                g.strip().lower() for g in row[0]["groups"].split(",") if g.strip()
            }
    return groups


def _share_mode_of(row) -> str:
    if row["mk_control"]:
        return "take"
    return "controller" if row["role"] == "controller" else "viewer"


def _share_info(row, now: Optional[int] = None) -> dict:
    now = int(time.time()) if now is None else now
    info = SHARE_MODES.get(_share_mode_of(row), SHARE_MODES["viewer"])
    return {
        "id": row["share_id"],
        "mode": _share_mode_of(row),
        "mode_label": info["label"],
        "role": row["role"],
        "url": share_url(row["share_id"]),
        "label": row["label"] or "",
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "revoked_at": row["revoked_at"],
        "uses": row["uses"] or 0,
        "last_used": row["last_used"],
        "expired": bool(row["revoked_at"] or row["expires_at"] <= now),
    }


@router.get("/api/workspace/share")
async def list_workspace_shares(request: Request):
    user, groups = request_identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if is_disabled(user):
        raise HTTPException(status_code=403, detail="account disabled")
    if not (_caller_groups(user, groups) & SHARE_ALLOWED_GROUPS):
        raise HTTPException(status_code=403, detail="sharing is not enabled for this account")
    now = int(time.time())
    rows = query(
        "SELECT * FROM shares WHERE owner = ? AND revoked_at IS NULL AND expires_at > ? "
        "ORDER BY created_at DESC",
        (user, now),
    )
    return {"user": user, "shares": [_share_info(row, now) for row in rows]}


@router.post("/api/workspace/share")
async def create_workspace_share(
    payload: dict, request: Request, background: BackgroundTasks
):
    user, groups = request_identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if is_disabled(user):
        raise HTTPException(status_code=403, detail="account disabled")
    if not (_caller_groups(user, groups) & SHARE_ALLOWED_GROUPS):
        raise HTTPException(status_code=403, detail="sharing is not enabled for this account")
    if not SHARE_SECRET:
        raise HTTPException(status_code=503, detail="sharing is not configured")

    mode = normalize_share_mode(str(payload.get("mode") or payload.get("role") or "viewer"))
    if not mode:
        raise HTTPException(status_code=400, detail="mode must be view, control or take")
    spec = SHARE_MODES[mode]

    try:
        ttl = int(payload.get("ttl") or SHARE_DEFAULT_TTL)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="ttl must be a number of seconds")
    ttl = max(SHARE_MIN_TTL, min(SHARE_MAX_TTL, ttl))

    label = re.sub(r"[\r\n\t]+", " ", str(payload.get("label") or "")).strip()[:80]

    now = int(time.time())
    share_id = secrets.token_hex(16)
    id_hash = share_id_hash(share_id)
    expires_at = now + ttl
    execute(
        "INSERT INTO shares (id_hash, share_id, owner, role, mk_control, label, "
        "created_at, created_by, expires_at, revoked_at, last_used, last_ip, uses) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 0)",
        (
            id_hash, share_id, user, spec["role"], 1 if spec["mk_control"] else 0,
            label, now, user, expires_at,
        ),
    )
    row = query("SELECT * FROM shares WHERE id_hash = ?", (id_hash,))[0]
    invalidate_token_sync(user)
    sync_note = ""
    try:
        await sync_tokens(user, force=True)
    except TokenSyncNotSecure as exc:
        # Creating a link for a stopped workspace is allowed; the guest's first
        # open starts the session and provisions the table then.
        sync_note = str(exc)

    info = _share_info(row, now)
    client_ip = request.client.host if request.client else ""
    srow = query("SELECT email FROM sessions WHERE username = ?", (user,))
    email_to = (
        srow[0]["email"] if srow and srow[0]["email"]
        else f"{user}@rohan.run.place"
    )
    _share_audit(id_hash, user, user, "create", f"mode={mode} ttl={ttl} label={label!r}", client_ip)
    background.add_task(
        send_share_email, user, mode, info["url"], expires_at, label, user, client_ip
    )
    return {
        "ok": True,
        "share": info,
        "expires_in": ttl,
        "sync": sync_note or "ready",
        "email_to": email_to,
    }


@router.delete("/api/workspace/share/{share_id}")
async def revoke_workspace_share(share_id: str, request: Request):
    user, groups = request_identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if is_disabled(user):
        raise HTTPException(status_code=403, detail="account disabled")
    if not (_caller_groups(user, groups) & SHARE_ALLOWED_GROUPS):
        raise HTTPException(status_code=403, detail="sharing is not enabled for this account")
    if not re.fullmatch(r"[0-9a-f]{32}", share_id or ""):
        raise HTTPException(status_code=404, detail="share not found")
    id_hash = share_id_hash(share_id)
    rows = query(
        "SELECT * FROM shares WHERE id_hash = ? AND owner = ?", (id_hash, user)
    )
    if not rows:
        raise HTTPException(status_code=404, detail="share not found")
    now = int(time.time())
    if not rows[0]["revoked_at"]:
        execute("UPDATE shares SET revoked_at = ? WHERE id_hash = ?", (now, id_hash))
        _share_audit(
            id_hash, user, user, "revoke", "",
            request.client.host if request.client else "",
        )
    invalidate_token_sync(user)
    try:
        await sync_tokens(user, force=True)
    except TokenSyncNotSecure:
        pass
    row = query("SELECT * FROM shares WHERE id_hash = ?", (id_hash,))[0]
    return {"ok": True, "share": _share_info(row, now)}


@router.get("/api/workspace")
async def workspace_status(request: Request):
    user, _groups = request_identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if is_disabled(user):
        raise HTTPException(status_code=403, detail="account disabled")
    try:
        container = await asyncio.wait_for(
            asyncio.to_thread(workspace_container, user), timeout=15
        )
        state = await asyncio.wait_for(
            asyncio.to_thread(workspace_state, container), timeout=15
        )
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="workspace status timed out")
    return {"user": user, "state": state}


@router.post("/api/workspace/{action}")
async def workspace_control(action: str, request: Request):
    user, _groups = request_identity(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthenticated")
    if is_disabled(user):
        raise HTTPException(status_code=403, detail="account disabled")
    if action not in WORKSPACE_ACTIONS:
        raise HTTPException(status_code=400, detail="unknown action")

    container = await asyncio.to_thread(workspace_container, user)

    if action in ("start", "restart"):
        # Only an explicit restart rebuilds the container. "start" must wake a
        # paused session in place (ensure_session unpauses it) so the user
        # keeps their desktop, tabs and running apps.
        if action == "restart" and container is not None:
            try:
                async with lock_for(user):
                    await asyncio.to_thread(recreate_container, user)
            except Exception as exc:
                raise HTTPException(status_code=503, detail=f"restart failed: {exc}")
        try:
            upstream = await ensure_session(user)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except CapacityError as exc:
            raise HTTPException(status_code=429, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=503, detail=str(exc))
        return {"user": user, "state": "running", "upstream": upstream}

    if container is None:
        raise HTTPException(status_code=404, detail="workspace not created yet")

    try:
        async with lock_for(user):
            await asyncio.to_thread(container.reload)
            if action == "pause" and container.status == "running":
                await asyncio.to_thread(container.pause)
            elif action == "resume" and container.status == "paused":
                await asyncio.to_thread(container.unpause)
            elif action == "stop" and container.status in ("running", "paused"):
                if container.status == "paused":
                    await asyncio.to_thread(container.unpause)
                await asyncio.to_thread(container.stop, timeout=15)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    # Pause/resume/stop are activity: restart the idle clock so a manual pause
    # is not stopped moments later by a stale last_seen.
    execute(
        "UPDATE sessions SET last_seen = ? WHERE username = ?",
        (int(time.time()), user),
    )
    return {"user": user, "state": await asyncio.to_thread(workspace_state, container)}


@router.post("/api/provision/{username}")
async def provision(username: str, request: Request):
    if not ADMIN_TOKEN or request.headers.get("x-admin-token") != ADMIN_TOKEN:
        raise HTTPException(status_code=403, detail="forbidden")
    user = sanitize(username)
    if not user:
        raise HTTPException(status_code=400, detail="bad username")
    try:
        upstream = await ensure_session(user)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except CapacityError as exc:
        raise HTTPException(status_code=429, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    return {"user": user, "upstream": upstream}


@router.get("/api/sandboxes")
async def sandboxes(request: Request):
    check_origin(request)
    try:
        containers = await asyncio.to_thread(lambda: dc().containers.list(all=True))
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)

    result = []
    for container in containers:
        if not container.name.startswith(SANDBOX_PREFIX):
            continue
        ports: Dict[int, set] = {}
        if container.status == "running":
            try:
                ports = await asyncio.to_thread(listening_ports, container)
            except Exception:
                ports = {}
        ip = container_ip_on(container, INTERNAL_NET)
        result.append(
            {
                "name": container.name,
                "short": container.name[len(SANDBOX_PREFIX):][:10],
                "status": container.status,
                "internal_ip": ip,
                "ports": [
                    {"port": port, "scope": scope_of(addresses)}
                    for port, addresses in sorted(ports.items())
                    if port not in BLOCKED_PORTS
                ],
            }
        )
    return {"sandboxes": result}
