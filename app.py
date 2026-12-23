"""browser-gateway: SSO-gated, per-user Selkies Firefox sessions with In-House DNS & Gotos.

Responsibilities
----------------
* In-House DNS Server (port 53 UDP & TCP): firm-wide gotos, internal names, upstream fallback.
* Firm-wide Gotos & DNS Management UI & API (/gotos, /api/gotos, /resolve-goto).
* Seamless SSO Auth handler for Nginx (/internal/authz): auto-authenticates browser sessions by IP.
* Forward-auth endpoint for browser gateway (/authorize).
* Provision/start/stop one ``ff-<user>`` container per LLDAP user.
* Serve a per-user PAC file (internal names direct, everything else via Squid).
* Serve the in-browser portal (app tiles + sandbox port launcher + gotos launcher).
* Render per-user Squid ACLs and reload Squid.
* Expose ``127.0.0.1`` ports from OpenHands sandboxes on ``browser-internal``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import smtplib
import ssl
import uuid
import datetime
import re
import sqlite3
import struct
import time
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from email.message import EmailMessage
from email.utils import formataddr
from typing import Dict, List, Optional

import docker
from docker.types import Mount
import dns.message
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.rcode
import dns.rrset
import httpx
from docker.errors import APIError, NotFound
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

log = logging.getLogger("browser-gateway")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

AUTHELIA_URL = os.getenv("AUTHELIA_URL", "http://authelia:9091").rstrip("/")
DOCKER_HOST = os.getenv("DOCKER_HOST", "tcp://docker-socket-proxy:2375")
MAX_SESSIONS = int(os.getenv("MAX_SESSIONS", "3"))

# Shared OpenCode web host: the workspace that owns the single instance.
OPENCODE_OWNER = os.getenv("OPENCODE_WORKSPACE_USER", "rohan")
OPENCODE_PORT = int(os.getenv("OPENCODE_PORT", "4096"))
OPENCODE_READY_TTL = int(os.getenv("OPENCODE_READY_TTL", "15"))
# How long a cold OpenCode listener may take before we give up. Kept short so a
# broken workspace can never tie up a worker thread for minutes.
OPENCODE_READY_TIMEOUT = float(os.getenv("OPENCODE_READY_TIMEOUT", "15"))
# After a failed readiness probe, fail fast for this long instead of retrying on
# every request. This is what stops a persistently-down workspace from
# saturating the thread pool.
OPENCODE_FAIL_TTL = int(os.getenv("OPENCODE_FAIL_TTL", "60"))
_opencode_ready_until = 0.0
_opencode_ready_ip = ""
_opencode_fail_until = 0.0
_opencode_fail_reason = ""
_opencode_ready_lock = threading.Lock()
# Readiness probes do blocking Docker/TCP work. Run them on a private pool so a
# slow or broken OpenCode workspace can never starve the default executor that
# serves /api/workspace, the idle reaper and every other Docker call.
_opencode_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="opencode-ready")
FF_IMAGE = os.getenv("FF_IMAGE", "lscr.io/linuxserver/firefox:latest")
WORKSPACE_IDENTITY_INIT = os.getenv(
    "WORKSPACE_IDENTITY_INIT",
    "/home/ubuntu/Workspace/browser/workspace-identity-init.sh",
)
WORKSPACE_IDENTITY_LABEL = "username-home-v1-fixed-shadow"
NGINX_IP = os.getenv("NGINX_IP", "172.30.0.2")
# Mail protocols (IMAP/SMTP) are published on the docker bridge gateway,
# not proxied by nginx. Point mail hostnames at the host so 993/465/587
# reach docker-mailserver and the TLS cert (SAN includes mail.*) matches.
MAIL_IP = os.getenv("MAIL_IP", "172.30.0.1")
GATEWAY_IP = os.getenv("GATEWAY_IP", "172.30.0.4")
PROFILES_DIR = os.getenv("PROFILES_DIR", "/home/ubuntu/Workspace/browser/profiles")
SQUID_USERS_DIR = os.getenv("SQUID_USERS_DIR", "/home/ubuntu/Workspace/browser/squid/users")
DB_PATH = os.getenv("DB_PATH", "/data/gateway.db")
LLDAP_DB_PATH = os.getenv("LLDAP_DB_PATH", "/lldap_data/users.db")
ADMIN_IPS_FILE = os.path.join(SQUID_USERS_DIR, "admin_ips.txt")
ADULT_EXEMPT_IPS_FILE = os.path.join(SQUID_USERS_DIR, "adult_exempt_ips.txt")
OFFBOARD_DEFAULT_RETENTION_DAYS = int(os.getenv("OFFBOARD_RETENTION_DAYS", "30"))
# Idle standby: pause after this many idle minutes, then stop after this
# many more. 0 disables that stage. A paused session keeps its slot and
# is resumed transparently by ensure_session().
IDLE_PAUSE_MINUTES = int(os.getenv("IDLE_PAUSE_MINUTES", os.getenv("IDLE_MINUTES", "20")))
IDLE_STOP_MINUTES = int(os.getenv("IDLE_STOP_MINUTES", "1440"))
ALLOWED_GROUPS = {
    g.strip().lower()
    for g in os.getenv("ALLOWED_GROUPS", "admins,apps-all,ai-dev-core,browser,myapps").split(",")
    if g.strip()
}
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")
ADGUARD_USER = os.getenv("ADGUARD_USER", "admin")
ADGUARD_PASS = os.getenv("ADGUARD_PASS", "")
TZ = os.getenv("TZ", "Asia/Kolkata")

# Public screen-sharing broker.  SHARE_SECRET is the only long-lived secret:
# the Selkies master token, the owner token and every share token are derived
# from it, so a gateway restart never invalidates a live share.
SHARE_SECRET = os.getenv("SHARE_SECRET", "")
SHARE_BASE_DOMAIN = os.getenv("SHARE_BASE_DOMAIN", "share.rohan.run.place").strip(".")
SHARE_DEFAULT_TTL = int(os.getenv("SHARE_DEFAULT_TTL", "3600"))
SHARE_MAX_TTL = int(os.getenv("SHARE_MAX_TTL", "86400"))
SHARE_TOKEN_SYNC_TTL = int(os.getenv("SHARE_TOKEN_SYNC_TTL", "3"))
# A take-control link only holds keyboard/mouse authority while its guest page
# keeps checking in.  This lets control fall back to the owner shortly after
# the guest closes the tab, without the owner having to revoke anything.
SHARE_TAKEOVER_WINDOW = int(os.getenv("SHARE_TAKEOVER_WINDOW", "75"))
SHARE_MIN_TTL = int(os.getenv("SHARE_MIN_TTL", "300"))
SHARE_ALLOWED_GROUPS = {
    g.strip().lower()
    for g in os.getenv(
        "SHARE_ALLOWED_GROUPS", "admins,apps-all,ai-dev-core,browser,myapps"
    ).split(",")
    if g.strip()
}

# Outbound notification mail.  MyApps shares are announced to the owner's
# mailbox; the sender is a dedicated, recognisable service identity.
SMTP_HOST = os.getenv("SMTP_HOST", "mailserver")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "admin@rohan.run.place")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "myapps@rohan.run.place")
SMTP_FROM_NAME = os.getenv("SMTP_FROM_NAME", "MyApps Workspaces")
SMTP_REPLY_TO = os.getenv("SMTP_REPLY_TO", "admin@rohan.run.place")

BROWSER_NET = "browser-net"
INTERNAL_NET = "browser-internal"
SELKIES_PORT = 3000
SQUID_CONTAINER = "squid"
SANDBOX_PREFIX = "oh-agent-server-"
BLOCKED_PORTS = {8000, 8001, 8011, 8012, 47099}

DEFAULT_ALLOW_DOMAINS = (
    ".github.com .githubusercontent.com .pypi.org .npmjs.org .nodejs.org "
    ".docker.io .docker.com .google.com .gstatic.com .wikipedia.org "
    ".openai.com .anthropic.com .debian.org .ubuntu.com .cloudflare.com "
    ".letsencrypt.org .mozilla.org .mozilla.net .firefox.com .example.com"
)

PUBLIC_HOSTS = [
    "auth.rohan.run.place",
    "myapps.rohan.run.place",
    "browser.rohan.run.place",
    "mail.rohan.run.place",
    "webmail.rohan.run.place",
    "user.rohan.run.place",
    "users.rohan.run.place",
    "openhands.rohan.run.place",
    "opencode.rohan.run.place",
    "mailpit.rohan.run.place",
    "koel.rohan.run.place",
    "cockpit.rohan.run.place",
    "portainer.rohan.run.place",
    "goto.rohan.run.place",
    "firewall.rohan.run.place",
    "internal.rohan.run.place",
    "status.rohan.run.place",
    "jobs.rohan.run.place",
    "db.rohan.run.place",
    "incidents.rohan.run.place",
    "ui.rohan.run.place",
    "paperclip.rohan.run.place",
    "metrics.rohan.run.place",
    "opencode-host.rohan.run.place",
    "ai.rohan.run.place",
]

DEFAULT_SHORT_NAMES = [
    "koel",
    "mail",
    "webmail",
    "cockpit",
    "portainer",
    "user",
    "users",
    "openhands",
    "opencode",
    "mailpit",
    "auth",
    "myapps",
    "browser",
    "goto",
    "go",
    "firewall",
    "internal",
    "status",
    "incidents",
    "jobs",
    "ui",
    "paperclip",
    "metrics",
    "opencode-host",
    "ai",
]

EXTRA_HOSTS = {h: NGINX_IP for h in PUBLIC_HOSTS + DEFAULT_SHORT_NAMES}
EXTRA_HOSTS["browser-gateway"] = GATEWAY_IP
for _proto_host in ("imap", "smtp", "imap.rohan.run.place", "smtp.rohan.run.place", "mail", "mail.rohan.run.place"):
    EXTRA_HOSTS[_proto_host] = MAIL_IP
for _webmail_host in ("webmail", "webmail.rohan.run.place"):
    EXTRA_HOSTS[_webmail_host] = NGINX_IP

DEFAULT_GOTOS = [
    ("koel", "https://koel.rohan.run.place/", "Koel Music", "Stream company audio & music library", "Entertainment", "music", 1),
    ("mail", "https://mail.rohan.run.place/", "Webmail", "SnappyMail firm-wide webmail client", "Communication", "mail", 1),
    ("webmail", "https://mail.rohan.run.place/", "Webmail", "SnappyMail firm-wide webmail client", "Communication", "mail", 1),
    ("cockpit", "https://cockpit.rohan.run.place/", "Cockpit Admin", "Linux server performance & storage admin", "Infrastructure", "server", 1),
    ("portainer", "https://portainer.rohan.run.place/", "Portainer CE", "Docker containers, stacks & images management", "Infrastructure", "box", 1),
    ("users", "https://user.rohan.run.place/", "User Directory", "LLDAP user directory & identity administration", "Administration", "users", 1),
    ("user", "https://user.rohan.run.place/", "User Directory", "LLDAP user directory & identity administration", "Administration", "user", 1),
    ("openhands", "https://openhands.rohan.run.place/", "OpenHands", "Autonomous AI coding agent platform", "AI & Dev", "cpu", 1),
    ("ai", "https://ai.rohan.run.place/", "Firm AI Gateway", "Multi-provider free-tier AI router, failover & telemetry portal", "AI & Dev", "cpu", 1),
    ("opencode", "https://opencode.rohan.run.place/", "OpenCode", "Cloud VS Code web development environment", "AI & Dev", "code", 1),
    ("mailpit", "https://mailpit.rohan.run.place/", "Mailpit", "Developer email capture & SMTP testing inbox", "AI & Dev", "inbox", 1),
    ("auth", "https://auth.rohan.run.place/", "SSO Portal", "Authelia Single Sign-On identity portal", "Administration", "shield", 1),
    ("myapps", "https://myapps.rohan.run.place/", "MyApps", "Self-service Linux workspace & app store powered by Selkies", "Workspaces", "grid", 1),
    ("browser", "https://myapps.rohan.run.place/", "MyApps", "Self-service Linux workspace & app store powered by Selkies", "Workspaces", "grid", 1),
    ("goto", "https://goto.rohan.run.place/gotos", "In-House DNS", "Firm-wide short names & DNS gotos manager", "Network", "compass", 1),
    ("go", "https://goto.rohan.run.place/gotos", "In-House DNS", "Firm-wide short names & DNS gotos manager", "Network", "compass", 1),
    ("firewall", "https://firewall.rohan.run.place/", "Firewall & Traffic Limiter", "AdGuard Home DNS firewall, query inspector & Squid traffic control", "Infrastructure", "shield", 1),
    ("internal", "https://internal.rohan.run.place/", "Internal Homelab Hub", "Internal-only applications, developer portals and services", "Administration", "layers", 1),
    ("portal", "https://internal.rohan.run.place/", "Firm Portal", "Home portal: app tiles, internal-only labels and site access control", "Administration", "home", 1),
    ("home", "https://internal.rohan.run.place/", "Firm Portal", "Home portal: app tiles, internal-only labels and site access control", "Administration", "home", 1),
    ("whoami", "https://auth.rohan.run.place/whoami", "WhoAmI", "Read-only inspector of all stored identity, group & session data for your account", "Administration", "user", 1),
    ("status", "https://status.rohan.run.place/", "System Status", "Live lightweight status indicator and auto-registering health monitor for all homelab services", "Infrastructure", "activity", 1),
    ("jobs", "https://jobs.rohan.run.place/", "Scheduled Jobs & Audit", "Unified monitor, control plane, and audit log for host timers, cron, and app loops", "Infrastructure", "activity", 1),
    ("db", "https://db.rohan.run.place/", "Firm DB Explorer", "Autodiscovered cluster databases, schemas, storage files & DBA command console", "Infrastructure", "database", 1),
    ("incidents", "https://incidents.rohan.run.place/", "Firm Incident Viewer", "Incident archive, LDAP responder directory & alert ingest telemetry", "Infrastructure", "activity", 1),
]

_client: Optional[docker.DockerClient] = None
_http: Optional[httpx.AsyncClient] = None
_locks: Dict[str, asyncio.Lock] = {}


class CapacityError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# database
# --------------------------------------------------------------------------- #
def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = _db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                username     TEXT PRIMARY KEY,
                ip           TEXT UNIQUE,
                container    TEXT,
                groups       TEXT DEFAULT 'admins,apps-all,ai-dev-core,browser',
                display_name TEXT,
                email        TEXT,
                created_at   INTEGER,
                last_seen    INTEGER
            );
            CREATE TABLE IF NOT EXISTS gotos (
                keyword      TEXT PRIMARY KEY,
                target_url   TEXT NOT NULL,
                title        TEXT NOT NULL,
                description  TEXT,
                category     TEXT DEFAULT 'Internal',
                icon         TEXT DEFAULT 'link',
                is_system    INTEGER DEFAULT 0,
                created_at   INTEGER,
                updated_at   INTEGER
            );
            CREATE TABLE IF NOT EXISTS bridges (
                name       TEXT PRIMARY KEY,
                sandbox    TEXT,
                port       INTEGER,
                ip         TEXT,
                created_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS offboarding (
                username       TEXT PRIMARY KEY,
                state          TEXT NOT NULL DEFAULT 'active',
                reason         TEXT,
                actor          TEXT,
                created_at     INTEGER,
                updated_at     INTEGER,
                retention_days INTEGER DEFAULT 30,
                legal_hold     INTEGER DEFAULT 0,
                export_uri     TEXT,
                export_sha256  TEXT,
                notes          TEXT
            );
            CREATE TABLE IF NOT EXISTS released_ips (
                ip          TEXT PRIMARY KEY,
                username    TEXT,
                released_at INTEGER,
                hold_until  INTEGER
            );
            CREATE TABLE IF NOT EXISTS network_policy (
                username           TEXT PRIMARY KEY,
                adult_exempt       INTEGER DEFAULT 0,
                safe_search_exempt INTEGER DEFAULT 0,
                updated_at         INTEGER
            );
            CREATE TABLE IF NOT EXISTS offboarding_audit (
                id     INTEGER PRIMARY KEY AUTOINCREMENT,
                ts     INTEGER,
                actor  TEXT,
                target TEXT,
                action TEXT,
                detail TEXT,
                result TEXT
            );
            CREATE TABLE IF NOT EXISTS shares (
                id_hash      TEXT PRIMARY KEY,
                share_id     TEXT NOT NULL,
                owner        TEXT NOT NULL,
                role         TEXT NOT NULL DEFAULT 'viewer',
                mk_control   INTEGER DEFAULT 0,
                label        TEXT,
                created_at   INTEGER,
                created_by   TEXT,
                expires_at   INTEGER,
                revoked_at   INTEGER,
                last_used    INTEGER,
                last_ip      TEXT,
                uses         INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS shares_owner_idx
                ON shares(owner, revoked_at, expires_at);
            CREATE TABLE IF NOT EXISTS share_audit (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ts         INTEGER,
                share_hash TEXT,
                owner      TEXT,
                actor      TEXT,
                action     TEXT,
                detail     TEXT,
                ip         TEXT,
                result     TEXT
            );
            """
        )
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(sessions)").fetchall()}
        for col, coltype in [("groups", "TEXT"), ("display_name", "TEXT"), ("email", "TEXT"), ("authelia_cookie", "TEXT")]:
            if col not in cols:
                try:
                    conn.execute(f"ALTER TABLE sessions ADD COLUMN {col} {coltype}")
                except Exception:
                    pass

        now = int(time.time())
        for keyword, target, title, desc, cat, icon, is_sys in DEFAULT_GOTOS:
            conn.execute(
                """
                INSERT INTO gotos (keyword, target_url, title, description, category, icon, is_system, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(keyword) DO UPDATE SET
                    target_url = excluded.target_url,
                    title = excluded.title,
                    description = excluded.description,
                    category = excluded.category,
                    icon = excluded.icon,
                    is_system = excluded.is_system
                """,
                (keyword, target, title, desc, cat, icon, is_sys, now, now),
            )
        conn.commit()
    finally:
        conn.close()


def query(sql: str, args: tuple = ()):
    conn = _db()
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def execute(sql: str, args: tuple = ()) -> None:
    conn = _db()
    try:
        conn.execute(sql, args)
        conn.commit()
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# public screen sharing: derived credentials + Selkies secure-mode token sync
# --------------------------------------------------------------------------- #
class TokenSyncNotSecure(RuntimeError):
    """The workspace is not running Selkies secure mode yet."""


SHARE_MODES = {
    "viewer": {
        "label": "View only",
        "role": "viewer",
        "mk_control": False,
        "blurb": "The guest can watch your screen but cannot use the keyboard or mouse.",
    },
    "controller": {
        "label": "Collaborate",
        "role": "controller",
        "mk_control": False,
        "blurb": "The guest can watch and also use the keyboard and mouse with you.",
    },
    "take": {
        "label": "Take control",
        "role": "viewer",
        "mk_control": True,
        "blurb": "The guest controls the keyboard and mouse; you watch until they leave or you revoke the link.",
    },
}

_SHARE_TOKEN_CACHE: Dict[str, float] = {}
_SHARE_TOUCH: Dict[str, float] = {}


def _derived_token(kind: str, subject: str) -> str:
    """Derive a stable Selkies token from the one gateway secret.

    Nothing is stored: the owner token, the per-user Selkies master token and
    every share token can be recomputed after a restart, so live sessions and
    share links survive redeployments as long as SHARE_SECRET is unchanged.
    """
    if not SHARE_SECRET:
        raise TokenSyncNotSecure("SHARE_SECRET is not configured")
    digest = hmac.new(
        SHARE_SECRET.encode("utf-8"),
        f"{kind}:{subject}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def owner_token(user: str) -> str:
    return _derived_token("owner", user)


def master_token(user: str) -> str:
    return _derived_token("master", user)


def share_token(share_id: str) -> str:
    return _derived_token("share", share_id)


def share_id_hash(share_id: str) -> str:
    return hashlib.sha256(share_id.encode("utf-8")).hexdigest()


def share_url(share_id: str) -> str:
    return f"https://{share_id}.{SHARE_BASE_DOMAIN}/#token={share_token(share_id)}"


def normalize_share_mode(value: str) -> str:
    value = (value or "").strip().lower()
    aliases = {
        "view": "viewer", "viewer": "viewer", "read": "viewer",
        "readonly": "viewer", "read-only": "viewer", "read_only": "viewer",
        "control": "controller", "controller": "controller", "write": "controller",
        "collab": "controller", "collaborate": "controller", "collaborator": "controller",
        "take": "take", "take-control": "take", "take_control": "take",
        "exclusive": "take", "pilot": "take",
    }
    return aliases.get(value, "")


def invalidate_token_sync(user: str) -> None:
    _SHARE_TOKEN_CACHE.pop(user, None)


def active_share_rows(owner: str, now: Optional[int] = None):
    now = int(time.time()) if now is None else now
    return query(
        "SELECT share_id, role, mk_control, last_used FROM shares "
        "WHERE owner = ? AND revoked_at IS NULL AND expires_at > ? "
        "ORDER BY created_at",
        (owner, now),
    )


def _touch_share(id_hash: str, ip: str, count_use: bool = False) -> None:
    """Record share activity, throttled so asset storms do not hammer SQLite."""
    now = int(time.time())
    last = _SHARE_TOUCH.get(id_hash, 0)
    if count_use:
        _SHARE_TOUCH[id_hash] = now
        execute(
            "UPDATE shares SET last_used = ?, last_ip = ?, uses = uses + 1 WHERE id_hash = ?",
            (now, ip, id_hash),
        )
    elif now - last >= 10:
        _SHARE_TOUCH[id_hash] = now
        execute(
            "UPDATE shares SET last_used = ?, last_ip = ? WHERE id_hash = ?",
            (now, ip, id_hash),
        )


def _share_audit(share_hash: str, owner: str, actor: str, action: str,
                 detail: str = "", ip: str = "", result: str = "ok") -> None:
    try:
        execute(
            "INSERT INTO share_audit (ts, share_hash, owner, actor, action, detail, ip, result) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (int(time.time()), share_hash, owner, actor, action, detail[:1000], ip, result),
        )
    except Exception as exc:
        log.warning("share audit write failed: %s", exc)


def _share_table_for(user: str, now: Optional[int] = None) -> dict:
    now = int(time.time()) if now is None else now
    table = {owner_token(user): {"role": "controller", "slot": None}}
    mk_taken = False
    for row in active_share_rows(user, now):
        entry = {"slot": None}
        if row["role"] == "controller":
            entry["role"] = "controller"
        else:
            entry["role"] = "viewer"
            if row["mk_control"] and not mk_taken:
                # Only while the guest page is actually checking in; otherwise
                # a stale take-control link would keep the owner read-only.
                last_used = row["last_used"] or 0
                if last_used and now - last_used <= SHARE_TAKEOVER_WINDOW:
                    entry["mk_control"] = True
                    mk_taken = True
        table[share_token(row["share_id"])] = entry
    return table


async def sync_selkies_tokens(user: str, force: bool = False) -> dict:
    """Replace the session's Selkies token table with owner + active shares.

    Selkies reconciles a new table immediately: a removed token disconnects its
    client, so this call is also the revocation path.
    """
    assert _http is not None
    now = time.time()
    if not force and now - _SHARE_TOKEN_CACHE.get(user, 0) < SHARE_TOKEN_SYNC_TTL:
        return _share_table_for(user)
    async with lock_for("selkies-tokens:" + user):
        now = time.time()
        if not force and now - _SHARE_TOKEN_CACHE.get(user, 0) < SHARE_TOKEN_SYNC_TTL:
            return _share_table_for(user)
        try:
            container = await asyncio.to_thread(dc().containers.get, f"ff-{user}")
        except NotFound:
            raise TokenSyncNotSecure("workspace container is absent")
        ip = container_ip_on(container, BROWSER_NET)
        if not ip:
            raise TokenSyncNotSecure("workspace container has no browser-net address")
        table = _share_table_for(user)
        try:
            resp = await _http.post(
                f"http://{ip}:{SELKIES_PORT}/api/tokens",
                json=table,
                headers={"Authorization": f"Bearer {master_token(user)}"},
                timeout=5.0,
            )
        except Exception as exc:
            raise TokenSyncNotSecure(f"token sync failed: {exc}")
        if resp.status_code == 404:
            raise TokenSyncNotSecure("workspace is not running Selkies secure mode")
        if resp.status_code != 200:
            raise TokenSyncNotSecure(f"token sync rejected: HTTP {resp.status_code}")
        _SHARE_TOKEN_CACHE[user] = time.time()
        return table


async def sync_tokens(user: str, force: bool = False, timeout: float = 10.0) -> dict:
    """Bound a token sync so one slow Docker/Selkies call cannot wedge a lock."""
    try:
        return await asyncio.wait_for(
            sync_selkies_tokens(user, force=force), timeout=timeout
        )
    except asyncio.TimeoutError:
        raise TokenSyncNotSecure("token sync timed out")


def _smtp_send(message: EmailMessage) -> None:
    server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20)
    try:
        server.ehlo()
        server.starttls(context=ssl._create_unverified_context())
        server.ehlo()
        if SMTP_USER and SMTP_PASSWORD:
            server.login(SMTP_USER, SMTP_PASSWORD)
        server.send_message(message)
    finally:
        try:
            server.quit()
        except Exception:
            pass


def send_share_email(owner: str, mode: str, url: str, expires_at: int,
                     label: str, actor: str, client_ip: str) -> None:
    """Inform the workspace owner that a share link was just created."""
    if not SMTP_FROM or not SMTP_PASSWORD:
        log.info("share email skipped: SMTP is not configured")
        return
    row = query("SELECT display_name, email FROM sessions WHERE username = ?", (owner,))
    display = (row[0]["display_name"] if row and row[0]["display_name"] else owner.title())
    to_email = (row[0]["email"] if row and row[0]["email"] else f"{owner}@rohan.run.place")
    info = SHARE_MODES.get(mode, SHARE_MODES["viewer"])
    expires_local = datetime.datetime.fromtimestamp(expires_at).strftime("%Y-%m-%d %H:%M %Z")
    minutes = max(1, int((expires_at - time.time()) / 60))
    who = "you" if actor == owner else f"{actor}"
    label_line = f"\nLabel:      {label}" if label else ""
    body = (
        f"Hi {display},\n\n"
        f"A public screen-share link for your MyApps workspace was created by {who}.\n"
        f"Nobody can open it without the full link below.\n\n"
        f"Mode:       {info['label']}\n"
        f"Expires:    {expires_local} (about {minutes} minutes)\n"
        f"Created by: {actor} from {client_ip or 'unknown'}{label_line}\n\n"
        f"{info['blurb']}\n\n"
        f"Share link\n"
        f"----------\n"
        f"{url}\n\n"
        f"The link is a bearer credential: anyone who has it can join your desktop\n"
        f"until it expires. Send it only to the person you mean to invite, over a\n"
        f"private channel. To end access early, open MyApps and revoke the share.\n\n"
        f"If you did not expect this, revoke it now and change your password.\n\n"
        f"--\nMyApps Workspaces\n"
    )
    message = EmailMessage()
    message["From"] = formataddr((SMTP_FROM_NAME, SMTP_FROM))
    message["To"] = to_email
    if SMTP_REPLY_TO:
        message["Reply-To"] = SMTP_REPLY_TO
    message["Subject"] = f"[MyApps] {info['label']} link created for your workspace"
    message.set_content(body)
    try:
        _smtp_send(message)
        log.info("share email sent to %s for %s", to_email, owner)
    except Exception as exc:
        log.warning("share email to %s failed: %s", to_email, exc)


async def share_reaper() -> None:
    """Expire timed-out shares and refresh take-control token tables."""
    now = int(time.time())
    expired = query(
        "SELECT DISTINCT owner FROM shares WHERE revoked_at IS NULL AND expires_at <= ?",
        (now,),
    )
    if expired:
        execute(
            "UPDATE shares SET revoked_at = ? WHERE revoked_at IS NULL AND expires_at <= ?",
            (now, now),
        )
    owners = {r["owner"] for r in expired}
    for row in query(
        "SELECT DISTINCT owner FROM shares WHERE revoked_at IS NULL AND expires_at > ? AND mk_control = 1",
        (now,),
    ):
        owners.add(row["owner"])
    for owner in owners:
        invalidate_token_sync(owner)
        try:
            await sync_tokens(owner, force=True)
        except TokenSyncNotSecure:
            pass
        except Exception as exc:
            log.debug("share token refresh for %s skipped: %s", owner, exc)


# --------------------------------------------------------------------------- #
# in-house DNS server
# --------------------------------------------------------------------------- #
def resolve_internal_ip(qname: str) -> Optional[str]:
    qname = qname.strip().lower()
    if qname == "browser-gateway":
        return GATEWAY_IP
    if qname in EXTRA_HOSTS:
        return EXTRA_HOSTS[qname]
    if qname == "rohan.run.place" or qname.endswith(".rohan.run.place"):
        return NGINX_IP
    try:
        row = query("SELECT keyword FROM gotos WHERE keyword = ?", (qname,))
        if row:
            return NGINX_IP
    except Exception:
        pass
    return None


class DnsHandler:
    def __init__(self):
        self.upstream_servers = ["172.30.0.5", "1.1.1.1"]

    async def handle_query_bytes(self, data: bytes) -> bytes:
        try:
            req = dns.message.from_wire(data)
        except Exception:
            return b""

        resp = await self.handle_query_msg(req)
        return resp.to_wire() if resp else b""

    async def handle_query_msg(self, req: dns.message.Message) -> Optional[dns.message.Message]:
        if not req.question:
            return dns.message.make_response(req)

        q = req.question[0]
        qname = q.name.to_text().rstrip(".").lower()
        qtype = q.rdtype

        target_ip = resolve_internal_ip(qname)
        if target_ip:
            resp = dns.message.make_response(req)
            if qtype in (dns.rdatatype.A, dns.rdatatype.ANY):
                rrset = dns.rrset.from_text(q.name, 60, dns.rdataclass.IN, dns.rdatatype.A, target_ip)
                resp.answer.append(rrset)
            elif qtype == dns.rdatatype.AAAA:
                pass
            return resp

        for upstream in self.upstream_servers:
            try:
                upstream_resp = await asyncio.to_thread(dns.query.udp, req, upstream, timeout=2.0)
                return upstream_resp
            except Exception:
                continue

        resp = dns.message.make_response(req)
        resp.set_rcode(dns.rcode.SERVFAIL)
        return resp


class DnsUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, dns_handler: DnsHandler):
        self.dns_handler = dns_handler
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple):
        asyncio.create_task(self._process(data, addr))

    async def _process(self, data: bytes, addr: tuple):
        try:
            resp_wire = await self.dns_handler.handle_query_bytes(data)
            if resp_wire and self.transport and not self.transport.is_closing():
                self.transport.sendto(resp_wire, addr)
        except Exception as exc:
            log.debug("DNS UDP processing error: %s", exc)


async def start_dns_tcp(dns_handler: DnsHandler, host: str = "0.0.0.0", port: int = 53):
    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            while True:
                length_bytes = await reader.readexactly(2)
                length = int.from_bytes(length_bytes, byteorder="big")
                data = await reader.readexactly(length)
                resp_bytes = await dns_handler.handle_query_bytes(data)
                writer.write(len(resp_bytes).to_bytes(2, byteorder="big") + resp_bytes)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except Exception as exc:
            log.debug("DNS TCP error: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handle_client, host, port)
    return server


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def dc() -> docker.DockerClient:
    global _client
    if _client is None:
        _client = docker.DockerClient(base_url=DOCKER_HOST, timeout=180)
    return _client


def sanitize(username: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "", (username or "").strip().lower())[:32]


def lock_for(user: str) -> asyncio.Lock:
    if user not in _locks:
        _locks[user] = asyncio.Lock()
    return _locks[user]


def running_sessions() -> int:
    try:
        containers = dc().containers.list(all=True)
    except Exception:
        return 0
    # A paused session still owns its slot and its RAM reservation, so it
    # counts toward MAX_SESSIONS exactly like a running one.
    return sum(
        1
        for c in containers
        if c.name.startswith("ff-") and c.status in ("running", "paused")
    )


def container_ip_on(container, network: str) -> Optional[str]:
    try:
        container.reload()
    except Exception:
        pass
    nets = (container.attrs.get("NetworkSettings") or {}).get("Networks") or {}
    return (nets.get(network) or {}).get("IPAddress") or None


def allocate_ip(user: str) -> str:
    used = {
        row["ip"]
        for row in query("SELECT ip FROM sessions WHERE username != ?", (user,))
        if row["ip"]
    }
    try:
        net = dc().networks.get(BROWSER_NET)
        for ep in (net.attrs.get("Containers") or {}).values():
            addr = (ep.get("IPv4Address") or "").split("/")[0]
            if addr:
                used.add(addr)
    except Exception:
        pass
    # Released addresses stay out of the pool for the retention window so a
    # new user cannot inherit the previous owner's policy.
    try:
        now = int(time.time())
        for row in query("SELECT ip FROM released_ips WHERE hold_until = 0 OR hold_until > ?", (now,)):
            if row["ip"]:
                used.add(row["ip"])
    except Exception:
        pass
    row = query("SELECT ip FROM sessions WHERE username = ?", (user,))
    if row and row[0]["ip"] and row[0]["ip"] not in used:
        return row[0]["ip"]
    for last in range(10, 100):
        ip = f"172.30.0.{last}"
        if ip not in used:
            return ip
    raise CapacityError("no free addresses on browser-net")


def write_policies(user: str) -> str:
    directory = os.path.join(PROFILES_DIR, user)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "policies.json")
    policies = {
        "policies": {
            "Certificates": {
                "Install": [
                    "/usr/lib/firefox/distribution/internal-ca.crt"
                ]
            },
            "Proxy": {
                "Mode": "autoConfig",
                "AutoConfigURL": "http://browser-gateway:8080/pac",
                "UseProxyForDNS": True,
                "Locked": True,
            },
            "DNSOverHTTPS": {"Enabled": False, "Locked": True},
            "Homepage": {
                "URL": "https://auth.rohan.run.place/",
                "StartPage": "homepage",
                "Locked": True,
            },
            "DisableTelemetry": True,
            "DisableFirefoxAccounts": True,
            "DisablePocket": True,
            "DisableFeedbackCommands": True,
            "DisableFormHistory": True,
            "PasswordManagerEnabled": False,
            "OfferToSaveLogins": False,
            "OverrideFirstRunPage": "",
            "OverridePostUpdatePage": "",
            "FirefoxHome": {
                "Search": False,
                "TopSites": False,
                "SponsoredTopSites": False,
                "Pocket": False,
                "SponsoredPocket": False,
                "Snippets": False,
                "Locked": True,
            },
            "Preferences": {
                "network.proxy.type": {"Value": 2, "Status": "locked"},
                "network.proxy.autoconfig_url": {
                    "Value": "http://browser-gateway:8080/pac",
                    "Status": "locked",
                },
                "network.proxy.socks_remote_dns": {"Value": True, "Status": "locked"},
                "network.dns.disablePrefetch": {"Value": True, "Status": "locked"},
                "network.trr.mode": {"Value": 5, "Status": "locked"},
                "network.proxy.allow_hijacking_localhost": {"Value": False, "Status": "locked"},
                "browser.fixup.alternate.enabled": {"Value": False, "Status": "locked"},
                "browser.fixup.dns_first_for_single_words": {"Value": True, "Status": "locked"},
                "security.enterprise_roots.enabled": {"Value": True, "Status": "locked"},
                "browser.startup.homepage": {
                    "Value": "https://auth.rohan.run.place/",
                    "Status": "locked",
                },
                "browser.newtabpage.enabled": {"Value": False, "Status": "locked"},
                "browser.tabs.warnOnClose": {"Value": False, "Status": "locked"},
                "datareporting.policy.dataSubmissionEnabled": {"Value": False, "Status": "locked"},
            },
        }
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(policies, handle, indent=2)
    os.chmod(path, 0o644)
    return path


def render_squid_acl(user: str, ip: str) -> bool:
    os.makedirs(SQUID_USERS_DIR, exist_ok=True)
    path = os.path.join(SQUID_USERS_DIR, f"{user}.conf")
    body = (
        f"# managed by browser-gateway for {user}\n"
        f"acl u_{user} src {ip}\n"
        f"http_access allow u_{user}\n"
    )
    changed = True
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as handle:
                changed = handle.read() != body
        except OSError:
            changed = True
    if not changed:
        return False
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    os.chmod(path, 0o644)
    try:
        dc().containers.get(SQUID_CONTAINER).exec_run(["squid", "-k", "reconfigure"])
        log.info("reloaded squid acl for %s at %s", user, ip)
    except Exception as exc:
        log.warning("squid reload failed: %s", exc)
    return True


def upsert_session(
    user: str,
    ip: str,
    name: str,
    groups: str = "admins,apps-all,ai-dev-core,browser",
    display_name: str = "",
    email: str = "",
    authelia_cookie: str = "",
) -> None:
    now = int(time.time())
    display_name = display_name or user.title()
    email = email or f"{user}@rohan.run.place"
    execute(
        """
        INSERT INTO sessions (username, ip, container, groups, display_name, email, authelia_cookie, created_at, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
            ip = excluded.ip,
            container = excluded.container,
            groups = excluded.groups,
            display_name = excluded.display_name,
            email = excluded.email,
            authelia_cookie = CASE WHEN excluded.authelia_cookie != '' THEN excluded.authelia_cookie ELSE sessions.authelia_cookie END,
            last_seen = excluded.last_seen
        """,
        (user, ip, name, groups, display_name, email, authelia_cookie, now, now),
    )


# --------------------------------------------------------------------------- #
# container lifecycle
# --------------------------------------------------------------------------- #
DESKTOP_SEED_CONFIG = """launchers = firefox.desktop
favorites = firefox.desktop
"""

DESKTOP_SEED_ICON = """[Desktop Entry]
Type=Application
Name=Firefox
Comment=Open the web browser
Exec=/usr/bin/firefox
Icon=firefox
Terminal=false
Categories=Network;WebBrowser;
"""


def seed_desktop(container) -> None:
    """Give every session an obvious way to reopen Firefox.

    The Selkies panel has no taskbar entry once the last Firefox window is
    closed, so a quick-launch button and a desktop icon make relaunching
    obvious instead of requiring a full workspace restart.
    """
    script = (
        "mkdir -p /config/.config/selkies-desktop /config/Desktop\n"
        "if [ ! -f /config/.config/selkies-desktop/config ]; then\n"
        "  printf '%s' \"$SEED_CONFIG\" > /config/.config/selkies-desktop/config\n"
        "fi\n"
        "printf '%s' \"$SEED_ICON\" > /config/Desktop/Firefox.desktop\n"
        "chmod 755 /config/Desktop/Firefox.desktop\n"
        "chown -R 1000:1000 /config/Desktop /config/.config/selkies-desktop\n"
        "touch /config/.config/panel-reload\n"
    )
    try:
        container.exec_run(
            ["sh", "-c", script],
            user="root",
            environment={
                "SEED_CONFIG": DESKTOP_SEED_CONFIG,
                "SEED_ICON": DESKTOP_SEED_ICON,
            },
        )
    except Exception as exc:
        log.warning("desktop seed failed for %s: %s", container.name, exc)


def create_container(user: str, ip: str) -> None:
    name = f"ff-{user}"
    policies = os.path.join(PROFILES_DIR, user, "policies.json")

    all_hosts = dict(EXTRA_HOSTS)
    try:
        rows = query("SELECT keyword FROM gotos")
        for r in rows:
            all_hosts[r["keyword"]] = NGINX_IP
    except Exception:
        pass

    # IMAP/SMTP/Mail protocols point to docker bridge gateway (docker-mailserver & host-published nginx)
    for _proto_host in ("imap", "smtp", "imap.rohan.run.place", "smtp.rohan.run.place", "mail", "mail.rohan.run.place"):
        all_hosts[_proto_host] = MAIL_IP
    # Webmail interfaces (HTTP/HTTPS) point to Nginx for SSO
    for _mail_host in ("webmail", "webmail.rohan.run.place"):
        all_hosts[_mail_host] = NGINX_IP

    ws_hostname = f"{user.replace('_', '-')}-workspace"
    container = dc().containers.create(
        FF_IMAGE,
        name=name,
        hostname=ws_hostname,
        network=BROWSER_NET,
        environment={
            "PUID": "1000",
            "PGID": "1000",
            "TZ": TZ,
            "SELKIES_DESKTOP": "true",
            # Meaningful shell identity: real LLDAP username, <user>-workspace
            # hostname, and /home/<user> (same persistent config volume as
            # /config, so all existing data and /config-based integrations work).
            "WORKSPACE_USER": user,
            "HOME": f"/home/{user}",
            "USER": user,
            "LOGNAME": user,
            # Resolution follows the client window, so text is rendered at the
            # real pixel size instead of being upscaled from 720p.  Users can
            # pick a preset or a custom size live in the sidebar's Resolution
            # tab; the server must not force manual mode or it ignores them.
            "SELKIES_UI_SIDEBAR_SHOW_SCREEN_SETTINGS": "true",
            "SELKIES_ENABLE_RESIZE": "true",
            # Low-bandwidth/lossy-link profile (Rohan's path: ~0.4-1.5 Mbps
            # fluctuating, 60-115 ms min RTT, ~3% retransmits). Keep bytes/frame
            # small: 12 fps (8-15 allowed), CRF 32 (26-38), peak 900 kbps
            # (300-900) so the client cannot select 1.4+ Mbps and trigger
            # backpressure/frame drops. No audio stream competing with video.
            # CSS scaling halves HiDPI backing-store pixels. Paint-over is
            # tamed (CRF 26, 2-frame burst instead of CRF 18/5) so updating a
            # still screen doesn't spike the link.
            "SELKIES_FRAMERATE": "12,8-15",
            "SELKIES_VIDEO_BITRATE": "700,300-900",
            "SELKIES_VIDEO_CRF": "32,26-38",
            "SELKIES_VIDEO_PAINTOVER_CRF": "26-26",
            "SELKIES_VIDEO_PAINTOVER_BURST_FRAMES": "2-2",
            "SELKIES_AUDIO_ENABLED": "false",
            "SELKIES_USE_CSS_SCALING": "true",
            "SELKIES_ENCODER": "h264enc",
            "SELKIES_CPU_ENCODE_THREADING": "true|locked",
            "SELKIES_VIDEO_STREAMING_MODE": "false|locked",
            "SELKIES_RATE_CONTROL_MODE": "crf",
            # Secure mode: every client presents a provisioned token.  This is
            # what lets a public share link carry its own role and lets the
            # broker revoke one guest without touching the owner.
            "SELKIES_MASTER_TOKEN": master_token(user),
            "SELKIES_ENABLE_BASIC_AUTH": "false",
            "SELKIES_ALLOWED_ORIGINS": "*",
            "SELKIES_ENABLE_COLLAB": "true",
            # Native #shared links carry no credential under secure mode; hide
            # that UI and hand out broker-issued links instead.
            "SELKIES_UI_SIDEBAR_SHOW_SHARING": "false",
            "PIXELFLUX_WAYLAND": "true",
            "no_proxy": "localhost,127.0.0.1,172.30.0.0/24,172.31.0.0/24,172.18.0.0/16,rohan.run.place,*.rohan.run.place",
            "NO_PROXY": "localhost,127.0.0.1,172.30.0.0/24,172.31.0.0/24,172.18.0.0/16,rohan.run.place,*.rohan.run.place",
        },
        volumes={
            f"{name}-config": {"bind": "/config", "mode": "rw"},
            WORKSPACE_IDENTITY_INIT: {"bind": "/custom-cont-init.d/10-workspace-identity", "mode": "ro"},
            policies: {"bind": "/usr/lib/firefox/distribution/policies.json", "mode": "ro"},
            "/home/ubuntu/Workspace/browser/internal-ca.crt": {"bind": "/usr/lib/firefox/distribution/internal-ca.crt", "mode": "ro"},
            "/home/ubuntu/Workspace/browser/selkies-proot": {"bind": "/usr/local/bin/selkies-proot", "mode": "ro"},
            "/home/ubuntu/Workspace/browser/00-proxy.sh": {"bind": "/etc/profile.d/00-proxy.sh", "mode": "ro"},
            "/opt/opencode/bin/opencode": {"bind": "/usr/local/bin/opencode", "mode": "ro"},
            # Host-installed FreeBuff CLI (Node 22 + npm package), human-only;
            # see workspace-identity-init.sh for the desktop launcher.
            "/opt/freebuff": {"bind": "/opt/freebuff", "mode": "ro"},
            "/opt/freebuff/freebuff-wrapper": {"bind": "/usr/local/bin/freebuff", "mode": "ro"},
        },
        mounts=[
            Mount(target=f"/home/{user}", source=f"{name}-config", type="volume", read_only=False),
        ],
        extra_hosts=all_hosts,
        dns=[GATEWAY_IP, "172.30.0.5"],
        shm_size="1g",
        mem_limit="5120m",
        nano_cpus=1_750_000_000,
        # Weight under CPU contention: workspace (incl. software x264) wins over
        # background Paperclip polling (set to cpu_shares=512 via docker update).
        cpu_shares=1536,
        pids_limit=4096,
                restart_policy={"Name": "no"},
        labels={
            "browser.managed": "true",
            "browser.user": user,
            "browser.share": "secure-v1",
            "browser.identity": WORKSPACE_IDENTITY_LABEL,
        },
        cap_drop=["ALL"],
        devices=["/dev/net/tun:/dev/net/tun:rwm"],
        cap_add=["CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER", "KILL", "SYS_PTRACE", "NET_ADMIN", "AUDIT_WRITE"],
    )
    browser_net = dc().networks.get(BROWSER_NET)
    try:
        browser_net.disconnect(container)
    except APIError:
        pass
    browser_net.connect(container, ipv4_address=ip, aliases=[name])
    dc().networks.get(INTERNAL_NET).connect(container)
    container.start()
    seed_desktop(container)
    log.info("created %s at %s", name, ip)


DESIRED_MEM = 5120 * 1024 * 1024
DESIRED_NANOCPUS = 1_500_000_000


def container_missing_secure_mode(container) -> bool:
    """True when a session cannot participate in secure-mode sharing yet."""
    try:
        env = {}
        for item in (container.attrs.get("Config", {}).get("Env") or []):
            if "=" in item:
                key, value = item.split("=", 1)
                env[key] = value
        labels = container.attrs.get("Config", {}).get("Labels") or {}
    except Exception:
        return True
    if labels.get("browser.share") != "secure-v1":
        return True
    if env.get("SELKIES_ENABLE_BASIC_AUTH") != "false":
        return True
    if env.get("SELKIES_ENABLE_COLLAB") != "true":
        return True
    if env.get("SELKIES_UI_SIDEBAR_SHOW_SHARING") != "false":
        return True
    owner = labels.get("browser.user") or ""
    if not owner:
        return True
    try:
        return env.get("SELKIES_MASTER_TOKEN") != master_token(owner)
    except Exception:
        return True


def container_is_stale(container) -> bool:
    """True when a session predates the current session configuration."""
    try:
        env = {}
        for item in (container.attrs.get("Config", {}).get("Env") or []):
            if "=" in item:
                key, value = item.split("=", 1)
                env[key] = value
        labels = container.attrs.get("Config", {}).get("Labels") or {}
    except Exception:
        return False
    # Secure mode (share broker) must be present before a session can be used.
    if container_missing_secure_mode(container):
        return True
    owner = labels.get("browser.user") or ""
    if not owner:
        return True
    if labels.get("browser.identity") != WORKSPACE_IDENTITY_LABEL:
        return True
    if env.get("WORKSPACE_USER") != owner:
        return True
    if env.get("HOME") != f"/home/{owner}":
        return True
    config = container.attrs.get("Config") or {}
    if config.get("Hostname") != f"{owner.replace('_', '-')}-workspace":
        return True
    mount_targets = {
        m.get("Destination")
        for m in (container.attrs.get("Mounts") or [])
        if isinstance(m, dict)
    }
    if f"/home/{owner}" not in mount_targets:
        return True
    for key in ("SELKIES_MANUAL_RESOLUTION", "SELKIES_MANUAL_WIDTH", "SELKIES_MANUAL_HEIGHT"):
        if env.get(key) not in (None, "", "0", "false", "False"):
            return True
    host = container.attrs.get("HostConfig") or {}
    if host.get("Memory") not in (None, DESIRED_MEM):
        return True
    if host.get("NanoCpus") not in (None, DESIRED_NANOCPUS, 1_750_000_000):
        return True
    return False


def recreate_container(user: str) -> str:
    """Recreate a session so immutable settings (env, limits) take effect.

    The ff-<user>-config volume survives, so files, Firefox profile and proot
    apps are kept; only the container layer and the live desktop are replaced.
    """
    name = f"ff-{user}"
    ip = None
    try:
        container = dc().containers.get(name)
    except NotFound:
        container = None
    if container is not None:
        ip = container_ip_on(container, BROWSER_NET)
        try:
            container.reload()
            if container.status == "paused":
                container.unpause()
        except Exception:
            pass
        try:
            container.stop(timeout=10)
        except Exception:
            pass
        container.remove(force=True)
    if not ip:
        row = query("SELECT ip FROM sessions WHERE username = ?", (user,))
        ip = row[0]["ip"] if row and row[0]["ip"] else None
    if not ip:
        ip = allocate_ip(user)
    write_policies(user)
    create_container(user, ip)
    try:
        render_policy_ips()
    except Exception as exc:
        log.warning("policy render after recreate failed: %s", exc)
    return ip


async def wait_healthy(ip: str, timeout: int = 120) -> bool:
    deadline = time.time() + timeout
    assert _http is not None
    while time.time() < deadline:
        try:
            response = await _http.get(f"http://{ip}:{SELKIES_PORT}/", timeout=3)
            if response.status_code == 200:
                return True
        except Exception:
            pass
        await asyncio.sleep(1)
    return False


async def ensure_session(user: str, groups: str = "admins,apps-all,ai-dev-core,browser", authelia_cookie: str = "") -> str:
    name = f"ff-{user}"
    async with lock_for(user):
        if is_disabled(user):
            raise PermissionError(f"{user} is disabled")
        if not lldap_user_exists(user):
            raise PermissionError(f"{user} no longer exists in LLDAP")
        try:
            container = await asyncio.to_thread(dc().containers.get, name)
        except NotFound:
            container = None

        if container is not None:
            ip = container_ip_on(container, BROWSER_NET)
            if container.status == "paused":
                # Already holds a slot and its RAM: never capacity-check it,
                # just wake it in place so the user keeps their desktop.
                if container_is_stale(container):
                    log.info("recreating paused %s to apply current settings", name)
                    await asyncio.to_thread(recreate_container, user)
                    container = await asyncio.to_thread(dc().containers.get, name)
                    ip = container_ip_on(container, BROWSER_NET)
                else:
                    log.info("resuming paused session %s", name)
                    await asyncio.to_thread(container.unpause)
            elif container.status != "running":
                if running_sessions() >= MAX_SESSIONS:
                    raise CapacityError("all browser slots are busy")
                if container_is_stale(container):
                    log.info("recreating %s to apply current settings", name)
                    await asyncio.to_thread(recreate_container, user)
                    container = await asyncio.to_thread(dc().containers.get, name)
                    ip = container_ip_on(container, BROWSER_NET)
                else:
                    await asyncio.to_thread(container.start)
            else:
                # A running session is normally left untouched, but secure
                # mode is a credential boundary and identity changes must be
                # applied; upgrade it once, in place.
                if container_is_stale(container):
                    log.info("recreating running %s to apply current settings", name)
                    await asyncio.to_thread(recreate_container, user)
                    container = await asyncio.to_thread(dc().containers.get, name)
                    ip = container_ip_on(container, BROWSER_NET)
            if not ip:
                for _ in range(20):
                    await asyncio.sleep(1)
                    ip = container_ip_on(container, BROWSER_NET)
                    if ip:
                        break
            if not ip:
                raise RuntimeError("container has no browser-net address")
            if not await wait_healthy(ip):
                raise RuntimeError("session did not become healthy")
            upsert_session(user, ip, name, groups=groups, authelia_cookie=authelia_cookie)
            await asyncio.to_thread(render_squid_acl, user, ip)
            await asyncio.to_thread(render_policy_ips)
            return f"{name}:{SELKIES_PORT}"

        if running_sessions() >= MAX_SESSIONS:
            raise CapacityError("all browser slots are busy")

        ip = allocate_ip(user)
        await asyncio.to_thread(write_policies, user)
        await asyncio.to_thread(create_container, user, ip)
        if not await wait_healthy(ip):
            raise RuntimeError("session did not become healthy")
        upsert_session(user, ip, name, groups=groups, authelia_cookie=authelia_cookie)
        await asyncio.to_thread(render_squid_acl, user, ip)
        await asyncio.to_thread(render_policy_ips)
        return f"{name}:{SELKIES_PORT}"


def has_active_viewer(container) -> bool:
    try:
        result = container.exec_run(["cat", "/proc/net/tcp", "/proc/net/tcp6"])
    except Exception:
        return False
    text = (result.output or b"").decode("utf-8", "ignore")
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[3] != "01":
            continue
        try:
            local_addr, local_port = parts[1].split(":")
            remote_addr = parts[2].split(":")[0]
            if int(local_port, 16) != SELKIES_PORT:
                continue
        except (ValueError, IndexError):
            continue
        if set(remote_addr) != {"0"}:
            return True
    return False


def idle_reap_once(now: Optional[int] = None) -> None:
    """One idle-standby pass: pause idle sessions, then stop them later.

    Stage 1 (IDLE_PAUSE_MINUTES): docker pause - frees CPU, keeps RAM/state.
    Stage 2 (IDLE_STOP_MINUTES, 0 = never): docker stop - frees RAM too.
    A connected viewer, or any authenticated request, refreshes last_seen and
    keeps the session awake. Paused containers cannot exec, so the viewer
    probe is only run for running ones; a paused session is stopped directly.
    """
    now = int(time.time()) if now is None else now
    pause_after = IDLE_PAUSE_MINUTES * 60
    stop_after = IDLE_STOP_MINUTES * 60
    rows = query("SELECT username, container, last_seen, ip FROM sessions")
    for row in rows:
        user = row["username"]
        name = row["container"] or f"ff-{user}"
        idle = now - (row["last_seen"] or now)
        try:
            container = dc().containers.get(name)
        except NotFound:
            execute("DELETE FROM sessions WHERE username = ?", (user,))
            continue
        except Exception as exc:
            log.warning("idle reap: cannot inspect %s: %s", name, exc)
            continue
        try:
            container.reload()
            status = container.status
        except Exception as exc:
            log.warning("idle reap: cannot reload %s: %s", name, exc)
            continue
        if status not in ("running", "paused"):
            continue
        # Reconcile a drifted container address. Docker can hand a session a
        # different browser-net IP after a recreate/reconnect; if the DB and
        # Squid ACL still point at the old address the user's workspace breaks
        # even though the container itself is healthy. Repair it in place.
        try:
            actual_ip = container_ip_on(container, BROWSER_NET)
        except Exception:
            actual_ip = None
        if actual_ip and actual_ip != row["ip"]:
            log.warning(
                "ip drift for %s: db=%s actual=%s; reconciling",
                user, row["ip"], actual_ip,
            )
            execute("UPDATE sessions SET ip = ? WHERE username = ?", (actual_ip, user))
            try:
                render_squid_acl(user, actual_ip)
                render_policy_ips()
            except Exception as exc:
                log.warning("ip drift: policy refresh failed for %s: %s", user, exc)
        if status == "running":
            try:
                if has_active_viewer(container):
                    execute(
                        "UPDATE sessions SET last_seen = ? WHERE username = ?",
                        (now, user),
                    )
                    continue
            except Exception as exc:
                log.warning("idle reap: viewer probe failed for %s: %s", name, exc)
        if stop_after and idle >= stop_after:
            log.info("stopping idle session %s (idle %ss)", name, idle)
            try:
                if status == "paused":
                    container.unpause()
                container.stop(timeout=20)
            except Exception as exc:
                log.warning("idle stop failed for %s: %s", name, exc)
            continue
        if status == "running" and pause_after and idle >= pause_after:
            log.info("pausing idle session %s (idle %ss)", name, idle)
            try:
                container.pause()
            except Exception as exc:
                log.warning("idle pause failed for %s: %s", name, exc)


_loop_stats: Dict[str, dict] = {
    "gateway-idle-reaper": {
        "job_id": "gateway-idle-reaper",
        "title": "Selkies Idle & Share Reaper",
        "source": "browser-gateway",
        "schedule": "every 60s",
        "description": "Pauses/stops idle ff-* workspaces and expires public share tokens.",
        "last_run_ts": 0,
        "last_status": "ok",
        "duration_ms": 0,
        "detail": "initialized",
    },
    "gateway-offboard-reconcile": {
        "job_id": "gateway-offboard-reconcile",
        "title": "Offboarding & Session Reconciler",
        "source": "browser-gateway",
        "schedule": "every 600s",
        "description": "Audits orphaned workspace directories, Squid ACLs, and released IPs.",
        "last_run_ts": 0,
        "last_status": "ok",
        "duration_ms": 0,
        "detail": "initialized",
    },
}


async def reaper() -> None:
    while True:
        try:
            await asyncio.sleep(60)
            t0 = time.perf_counter()
            await asyncio.wait_for(asyncio.to_thread(idle_reap_once), timeout=180)
            await share_reaper()
            _loop_stats["gateway-idle-reaper"].update({
                "last_run_ts": int(time.time()),
                "last_status": "ok",
                "duration_ms": round((time.perf_counter() - t0) * 1000),
                "detail": "idle & share pass ok",
            })
        except asyncio.CancelledError:
            return
        except Exception as exc:
            _loop_stats["gateway-idle-reaper"].update({
                "last_run_ts": int(time.time()),
                "last_status": "failed",
                "detail": str(exc)[:200],
            })
            log.warning("reaper error: %s", exc)
            await asyncio.sleep(5)


# --------------------------------------------------------------------------- #
# sandbox ports
# --------------------------------------------------------------------------- #
def parse_addr(addr_hex: str) -> str:
    if len(addr_hex) == 8:
        try:
            raw = bytes.fromhex(addr_hex)
            return ".".join(str(part) for part in raw[::-1])
        except ValueError:
            return addr_hex
    if len(addr_hex) == 32:
        return "::" if set(addr_hex) == {"0"} else "::1"
    return addr_hex


def listening_ports(container) -> Dict[int, set]:
    result = container.exec_run(["cat", "/proc/net/tcp", "/proc/net/tcp6"])
    text = (result.output or b"").decode("utf-8", "ignore")
    ports: Dict[int, set] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":
            continue
        try:
            address, port_hex = parts[1].split(":")
            port = int(port_hex, 16)
        except (ValueError, IndexError):
            continue
        ports.setdefault(port, set()).add(parse_addr(address))
    return ports


def scope_of(addresses: set) -> str:
    if "0.0.0.0" in addresses or "::" in addresses:
        return "public"
    if all(addr in ("127.0.0.1", "::1") for addr in addresses):
        return "local"
    return "internal"


def ensure_internal(container) -> None:
    try:
        dc().networks.get(INTERNAL_NET).connect(container)
    except APIError as exc:
        if "already exists" not in str(exc).lower():
            raise


def run_bridge(name: str, sandbox: str, port: int, ip: str) -> None:
    dc().containers.run(
        "alpine/socat:latest",
        f"TCP-LISTEN:{port},fork,reuseaddr,bind={ip} TCP:127.0.0.1:{port}",
        name=name,
        detach=True,
        auto_remove=True,
        network_mode=f"container:{sandbox}",
        cap_drop=["ALL"],
                labels={"browser.bridge": "true", "browser.sandbox": sandbox, "browser.port": str(port)},
    )
    log.info("bridge %s -> %s:%s", name, ip, port)


# --------------------------------------------------------------------------- #
# portals & ui
# --------------------------------------------------------------------------- #
PORTAL_HTML = """<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Internal Hub &amp; Access Control — rohan.run.place</title>
<link rel="icon" href="https://ui.rohan.run.place/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui.css?v=20261221_global">
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui-loader.css?v=20261219">
<script>(function(){try{var c=document.cookie,s=c.indexOf("rui_theme=dark")!==-1?"dark":c.indexOf("rui_theme=light")!==-1?"light":localStorage.getItem("rui-theme"),t=(s==="dark"||s==="light")?s:(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");document.documentElement.setAttribute("data-theme",t);}catch(e){}})();</script>
<script src="https://ui.rohan.run.place/run-ui.js?v=20261221_global" defer></script>
<script src="https://ui.rohan.run.place/run-ui-loader.js?v=20261219" defer></script>
<style>
  body {
    margin: 0;
    background: var(--rui-bg);
    color: var(--rui-text);
    font-family: var(--rui-font-sans);
    font-size: 13px;
    line-height: 1.4;
  }

  /* Slim 48px Sticky Navbar */
  .p-nav {
    position: sticky;
    top: 0;
    z-index: 60;
    height: 48px;
    padding: 0 20px;
    background: var(--rui-surface);
    border-bottom: 1px solid var(--rui-border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .p-brand {
    display: flex;
    align-items: center;
    gap: 9px;
    text-decoration: none;
    color: var(--rui-text);
    min-width: 0;
  }
  .p-brand-ico {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    background: var(--rui-primary);
    color: #ffffff;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .p-brand-title { font-size: 14px; font-weight: 700; letter-spacing: -0.015em; white-space: nowrap; }
  .p-dns-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 21px;
    padding: 0 8px;
    border-radius: 9999px;
    font-size: 10.5px;
    font-weight: 600;
    background: var(--rui-success-bg);
    color: var(--rui-success);
    border: 1px solid var(--rui-success-border);
    white-space: nowrap;
  }
  .p-dot { width: 6px; height: 6px; border-radius: 9999px; background: currentColor; }
  .nav-right { display: flex; align-items: center; gap: 6px; }
  .nav-link {
    padding: 5px 9px;
    border-radius: 6px;
    font-size: 12.5px;
    font-weight: 500;
    color: var(--rui-text-secondary);
    text-decoration: none;
    white-space: nowrap;
    transition: background 120ms ease, color 120ms ease;
  }
  .nav-link:hover { background: var(--rui-surface-subtle); color: var(--rui-text); }
  .rui-user-badge {
    padding: 2px 9px 2px 3px;
    background: var(--rui-surface-subtle);
    border: 1px solid var(--rui-border);
    border-radius: 9999px;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    text-decoration: none;
    color: var(--rui-text);
  }
  .rui-avatar-img { width: 24px; height: 24px; border-radius: 9999px; object-fit: cover; border: 1px solid var(--rui-primary-border); }
  .rui-user-name { font-size: 12px; font-weight: 600; color: var(--rui-text); line-height: 1.1; }
  .rui-user-role { font-size: 10px; color: var(--rui-text-muted); line-height: 1.1; }

  /* Main Container */
  .p-main { max-width: 1440px; margin: 0 auto; padding: 12px 20px 36px; }

  /* Compact Quick-Goto Bar */
  .goto-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 8px 12px;
    background: var(--rui-surface);
    border: 1px solid var(--rui-border);
    border-radius: 10px;
    margin-bottom: 14px;
  }
  .goto-strip-info { font-size: 12.5px; color: var(--rui-text-muted); display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .goto-strip-info strong { color: var(--rui-text); font-weight: 600; }
  .goto-strip-info code {
    font-family: var(--rui-font-mono);
    font-size: 11px;
    padding: 1px 5px;
    border-radius: 4px;
    background: var(--rui-surface-subtle);
    color: var(--rui-primary);
    border: 1px solid var(--rui-border);
  }
  .goto-controls { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .p-input {
    height: 30px;
    padding: 0 10px;
    border-radius: 6px;
    border: 1px solid var(--rui-border);
    background: var(--rui-code-bg);
    color: var(--rui-text);
    font-family: var(--rui-font-sans);
    font-size: 12.5px;
    outline: none;
  }
  .p-input::placeholder { color: var(--rui-text-subtle); }
  .p-input:focus { border-color: var(--rui-primary); box-shadow: 0 0 0 2px var(--rui-primary-ring); }
  .p-btn {
    height: 30px;
    padding: 0 11px;
    border-radius: 6px;
    border: 1px solid var(--rui-border);
    background: var(--rui-surface);
    color: var(--rui-text-secondary);
    font-family: var(--rui-font-sans);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    text-decoration: none;
    white-space: nowrap;
    transition: all 100ms ease;
  }
  .p-btn:hover:not(:disabled) { background: var(--rui-surface-subtle); border-color: var(--rui-border-hover); color: var(--rui-text); }
  .p-btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .p-btn-primary { background: var(--rui-primary); border-color: var(--rui-primary); color: #ffffff; }
  .p-btn-primary:hover:not(:disabled) { background: var(--rui-primary-hover); border-color: var(--rui-primary-hover); color: #ffffff; }
  .p-btn-warn { background: var(--rui-warning-bg); border-color: var(--rui-warning-border); color: var(--rui-warning); }
  .p-btn-warn:hover:not(:disabled) { filter: brightness(1.06); }
  .p-btn-ok { background: var(--rui-success-bg); border-color: var(--rui-success-border); color: var(--rui-success); }
  .p-btn-ok:hover:not(:disabled) { filter: brightness(1.06); }

  /* Section Headings */
  .sec-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin: 14px 0 8px;
    flex-wrap: wrap;
  }
  .sec-head h2 {
    margin: 0;
    font-size: 11.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--rui-text-muted);
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }
  .sec-sub { font-size: 11.5px; color: var(--rui-text-subtle); }
  .sec-link { font-size: 12px; font-weight: 500; color: var(--rui-primary); text-decoration: none; }
  .sec-link:hover { text-decoration: underline; }

  /* Access Control Panel (Hero Admin Control Plane) */
  .panel-card {
    background: var(--rui-surface);
    border: 1px solid var(--rui-border);
    border-radius: 10px;
    overflow: hidden;
    margin-bottom: 16px;
  }
  .panel-top {
    padding: 9px 12px;
    background: var(--rui-surface);
    border-bottom: 1px solid var(--rui-border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .panel-title-wrap { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .panel-title { font-size: 13.5px; font-weight: 700; color: var(--rui-text); margin: 0; }
  .panel-meta { font-size: 11.5px; color: var(--rui-text-muted); }
  .access-toolbar {
    padding: 7px 12px;
    background: var(--rui-surface-subtle);
    border-bottom: 1px solid var(--rui-border);
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .pill-btn {
    height: 24px;
    padding: 0 9px;
    border-radius: 9999px;
    border: 1px solid var(--rui-border);
    background: var(--rui-surface);
    color: var(--rui-text-muted);
    font-family: var(--rui-font-sans);
    font-size: 11.5px;
    font-weight: 500;
    cursor: pointer;
    transition: all 100ms ease;
  }
  .pill-btn:hover { color: var(--rui-text); border-color: var(--rui-border-hover); }
  .pill-btn.active {
    background: var(--rui-primary-soft);
    border-color: var(--rui-primary-border);
    color: var(--rui-primary);
    font-weight: 600;
  }

  /* Bulk Action Bar */
  .bulk-bar {
    display: none;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 7px 12px;
    background: var(--rui-primary-soft);
    border-bottom: 1px solid var(--rui-primary-border);
  }
  .bulk-bar.show { display: flex; }
  .bulk-count { font-size: 12px; font-weight: 700; color: var(--rui-primary); }
  .bulk-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  /* Access Table */
  .table-scroll { width: 100%; overflow-x: auto; max-height: 52vh; }
  table.access {
    width: 100%;
    border-collapse: collapse;
    text-align: left;
    min-width: 640px;
  }
  table.access thead th {
    position: sticky;
    top: 0;
    z-index: 2;
    background: var(--rui-surface-subtle);
    color: var(--rui-text-muted);
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    padding: 7px 12px;
    border-bottom: 1px solid var(--rui-border);
    white-space: nowrap;
  }
  table.access tbody td {
    padding: 6px 12px;
    border-bottom: 1px solid var(--rui-border);
    vertical-align: middle;
    font-size: 12.5px;
    color: var(--rui-text);
  }
  table.access tbody tr:last-child td { border-bottom: none; }
  table.access tbody tr:hover td { background: var(--rui-surface-hover); }
  table.access tbody tr.is-selected td { background: var(--rui-primary-soft); }
  .chk-cell { width: 34px; text-align: center; }
  .chk-cell input[type="checkbox"] { width: 14px; height: 14px; accent-color: var(--rui-primary); cursor: pointer; vertical-align: middle; }
  .name-cell { font-weight: 600; color: var(--rui-text); }
  .target-link {
    font-family: var(--rui-font-mono);
    font-size: 11.5px;
    color: var(--rui-text-secondary);
    text-decoration: none;
  }
  .target-link:hover { color: var(--rui-primary); text-decoration: underline; }
  .switch-cell { width: 120px; }
  .state-cell { width: 130px; }

  /* Switch */
  .switch { position: relative; display: inline-block; width: 36px; height: 20px; vertical-align: middle; }
  .switch input { opacity: 0; width: 0; height: 0; }
  .switch .slider {
    position: absolute;
    inset: 0;
    cursor: pointer;
    background: var(--rui-border-hover);
    border-radius: 9999px;
    transition: background 140ms ease;
  }
  .switch .slider::before {
    content: "";
    position: absolute;
    width: 14px;
    height: 14px;
    left: 3px;
    top: 3px;
    background: #ffffff;
    border-radius: 50%;
    transition: transform 140ms ease;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
  }
  .switch input:checked + .slider { background: var(--rui-warning); }
  .switch input:checked + .slider::before { transform: translateX(16px); }
  .switch input:disabled + .slider { opacity: 0.5; cursor: wait; }
  .switch input:focus-visible + .slider { outline: 2px solid var(--rui-primary); outline-offset: 2px; }

  .state-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    font-weight: 600;
    padding: 1px 8px;
    border-radius: 9999px;
    white-space: nowrap;
    border: 1px solid transparent;
  }
  .state-internal { color: var(--rui-warning); background: var(--rui-warning-bg); border-color: var(--rui-warning-border); }
  .state-public { color: var(--rui-success); background: var(--rui-success-bg); border-color: var(--rui-success-border); }
  .state-busy { color: var(--rui-text-muted); background: var(--rui-surface-subtle); border-color: var(--rui-border); }
  .state-fail { color: var(--rui-danger); background: var(--rui-danger-bg); border-color: var(--rui-danger-border); }

  /* Compact App Grids */
  .internal-wrap {
    border: 1px solid var(--rui-warning-border);
    background: var(--rui-surface);
    border-radius: 10px;
    padding: 10px 12px 12px;
    margin-bottom: 14px;
  }
  .internal-wrap .sec-head { margin: 0 0 8px; }
  .internal-wrap .sec-head h2 { color: var(--rui-warning); }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(215px, 1fr));
    gap: 8px;
  }
  .grid-empty {
    grid-column: 1 / -1;
    padding: 10px 12px;
    font-size: 12px;
    color: var(--rui-text-muted);
    background: var(--rui-surface-subtle);
    border: 1px dashed var(--rui-border);
    border-radius: 8px;
  }
  .tile {
    display: flex;
    flex-direction: column;
    padding: 9px 11px;
    background: var(--rui-surface);
    border: 1px solid var(--rui-border);
    border-radius: 8px;
    color: var(--rui-text);
    text-decoration: none;
    transition: border-color 120ms ease, background 120ms ease;
    min-height: 76px;
  }
  .tile:hover { border-color: var(--rui-primary); background: var(--rui-surface-hover); }
  .tile-top { display: flex; align-items: center; gap: 6px; margin-bottom: 4px; }
  .dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
  .tile-goto {
    font-family: var(--rui-font-mono);
    font-size: 10.5px;
    font-weight: 600;
    color: var(--rui-primary);
    background: var(--rui-primary-soft);
    border: 1px solid var(--rui-primary-border);
    padding: 1px 5px;
    border-radius: 4px;
  }
  .tile-internal {
    margin-left: auto;
    font-size: 10px;
    font-weight: 600;
    color: var(--rui-warning);
    background: var(--rui-warning-bg);
    border: 1px solid var(--rui-warning-border);
    padding: 1px 6px;
    border-radius: 9999px;
    white-space: nowrap;
  }
  .tile-name { font-weight: 600; font-size: 12.5px; color: var(--rui-text); }
  .tile-desc { color: var(--rui-text-muted); font-size: 11px; line-height: 1.3; margin-top: 2px; }

  /* Two-Column Utilities Row (OAuth + Sandboxes) */
  .util-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 12px; margin-top: 16px; }
  .util-card {
    background: var(--rui-surface);
    border: 1px solid var(--rui-border);
    border-radius: 10px;
    padding: 12px 14px;
  }
  .util-card h3 { margin: 0 0 3px; font-size: 13px; font-weight: 700; color: var(--rui-text); }
  .util-card p { margin: 0 0 9px; font-size: 11.5px; color: var(--rui-text-muted); }
  .util-card code {
    font-family: var(--rui-font-mono);
    font-size: 11px;
    padding: 1px 4px;
    border-radius: 4px;
    background: var(--rui-surface-subtle);
    border: 1px solid var(--rui-border);
  }
  .sandbox {
    background: var(--rui-surface-subtle);
    border: 1px solid var(--rui-border);
    border-radius: 8px;
    padding: 8px 10px;
    margin-bottom: 6px;
  }
  .sandbox-head { display: flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 600; }
  .ports { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }
  .custom { display: flex; gap: 5px; margin-top: 6px; }

  /* Toast */
  .p-toast {
    position: fixed;
    bottom: 16px;
    right: 16px;
    z-index: 200;
    background: var(--rui-surface);
    color: var(--rui-text);
    border: 1px solid var(--rui-border);
    border-radius: 8px;
    padding: 8px 13px;
    font-size: 12.5px;
    font-weight: 500;
    box-shadow: var(--rui-shadow-md);
    opacity: 0;
    transform: translateY(8px);
    pointer-events: none;
    transition: opacity 150ms ease, transform 150ms ease;
    max-width: 420px;
  }
  .p-toast.show { opacity: 1; transform: translateY(0); }
  .p-toast.ok { border-color: var(--rui-success-border); color: var(--rui-success); }
  .p-toast.err { border-color: var(--rui-danger-border); color: var(--rui-danger); }

  @media (max-width: 780px) {
    .p-nav { padding: 0 12px; }
    .nav-link.hide-sm, .p-dns-pill { display: none; }
    .p-main { padding: 10px 12px 28px; }
    .util-grid { grid-template-columns: 1fr; }
    table.access td.state-cell { display: none; }
  }
</style>
</head>
<body>
<header class="p-nav">
  <a class="p-brand" href="/">
    <span class="p-brand-ico" aria-hidden="true">
      <svg width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>
    </span>
    <span class="p-brand-title">Internal Hub</span>
    <span class="p-dns-pill"><span class="p-dot"></span>DNS Active</span>
  </a>
  <div class="nav-right">
    <a class="nav-link hide-sm" href="https://goto.rohan.run.place/">Gotos</a>
    <a class="nav-link hide-sm" href="https://myapps.rohan.run.place/">MyApps</a>
    <a class="nav-link hide-sm" href="/docs">Docs</a>
    <a class="nav-link hide-sm" href="https://repo.rohan.run.place/">Repos</a>
    <a class="nav-link hide-sm" id="hdrAccess" href="#accessPanel" style="display:none;">Access</a>
    <button type="button" class="rui-theme-toggle" data-rui-theme-toggle aria-label="Toggle theme">
      <svg data-rui-theme-icon width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"></svg>
      <span data-rui-theme-label>Dark</span>
    </button>
    <a class="rui-user-badge" href="https://auth.rohan.run.place/whoami" data-rui-user-badge>
      <img class="rui-avatar-img" src="https://auth.rohan.run.place/whoami/avatar" alt="__USER__">
      <div><div class="rui-user-name">__USER__</div><div class="rui-user-role">...</div></div>
    </a>
  </div>
</header>

<main class="p-main">
  <div class="goto-strip">
    <div class="goto-strip-info">
      <strong>Quick Goto</strong>
      <code>koel/</code><code>mail/</code><code>cockpit/</code><code>db/</code><code>repo/</code><code>myai/</code>
    </div>
    <div class="goto-controls">
      <input class="p-input" type="text" id="quickGoto" placeholder="Type keyword (e.g. koel, repo)" style="width:205px;" onkeydown="if(event.key==='Enter')launchGoto()">
      <button class="p-btn p-btn-primary" type="button" onclick="launchGoto()">Go /</button>
      <a class="p-btn" href="https://goto.rohan.run.place/">Manage Gotos</a>
    </div>
  </div>

  <!-- Admin Site Access Control (with Multi-Select, Select All & Bulk Actions) -->
  <section id="accessPanel" class="panel-card" style="display:none;">
    <div class="panel-top">
      <div class="panel-title-wrap">
        <h2 class="panel-title">Site Access Control</h2>
        <span class="panel-meta" id="accessCount">Loading sites...</span>
      </div>
      <div class="panel-meta">ON = Internal only (Docker, Tailscale &amp; LAN) · OFF = Public Internet (SSO still enforced)</div>
    </div>
    <div class="access-toolbar">
      <input class="p-input" id="accessFilter" type="search" placeholder="Filter by service or host... (/)" aria-label="Filter sites" style="width:240px;max-width:100%;">
      <button type="button" class="pill-btn active" data-state-filter="all">All</button>
      <button type="button" class="pill-btn" data-state-filter="internal">Internal only</button>
      <button type="button" class="pill-btn" data-state-filter="public">Public</button>
      <button type="button" class="p-btn" style="margin-left:auto;height:26px;font-size:11.5px;" onclick="loadAccess(true)">Refresh</button>
    </div>
    <div class="bulk-bar" id="bulkBar">
      <span class="bulk-count" id="bulkCount">0 selected</span>
      <div class="bulk-actions">
        <button type="button" class="p-btn p-btn-warn" id="bulkInternalBtn" onclick="bulkSetAccess(true)">Set Internal Only</button>
        <button type="button" class="p-btn p-btn-ok" id="bulkPublicBtn" onclick="bulkSetAccess(false)">Set Public</button>
        <button type="button" class="p-btn" onclick="clearSelection()">Clear</button>
      </div>
    </div>
    <div class="table-scroll">
      <table class="access">
        <thead>
          <tr>
            <th class="chk-cell"><input type="checkbox" id="selectAllChk" aria-label="Select all visible sites" title="Select / deselect all visible sites"></th>
            <th>Service</th>
            <th>Host</th>
            <th class="switch-cell">Internal only</th>
            <th class="state-cell">State</th>
          </tr>
        </thead>
        <tbody id="accessRows"><tr><td colspan="5" style="padding:18px;text-align:center;color:var(--rui-text-muted);">Loading sites...</td></tr></tbody>
      </table>
    </div>
  </section>

  <!-- Dynamically grouped by live nginx internal-only state -->
  <section class="internal-wrap" id="internalSection" style="display:none;">
    <div class="sec-head">
      <h2>Internal Only <span class="sec-sub">Blocked from public internet · Docker, Tailscale &amp; LAN only</span></h2>
    </div>
    <div class="grid" id="gridInternal"></div>
  </section>

  <div class="sec-head">
    <h2>Enterprise Applications</h2>
    <a class="sec-link" href="https://goto.rohan.run.place/">Manage all go links &rarr;</a>
  </div>
  <div class="grid" id="gridPublic">
    <a class="tile" href="https://internal.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#06b6d4;"></span><span class="tile-goto">internal/</span></div>
      <div class="tile-name">Internal Hub</div>
      <div class="tile-desc">Access control &amp; internal developer portal</div>
    </a>
    <a class="tile" href="https://goto.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#4f8cff;"></span><span class="tile-goto">goto/</span></div>
      <div class="tile-name">In-House DNS</div>
      <div class="tile-desc">Configure firm-wide gotos &amp; DNS records</div>
    </a>
    <a class="tile" href="https://jobs.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#2563eb;"></span><span class="tile-goto">jobs/</span></div>
      <div class="tile-name">Scheduled Jobs</div>
      <div class="tile-desc">Timers, cron rules &amp; audit timeline</div>
    </a>
    <a class="tile" href="https://myai.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#3b82f6;"></span><span class="tile-goto">myai/</span></div>
      <div class="tile-name">MyAI Copilot</div>
      <div class="tile-desc">AI assistant with terminal &amp; browser</div>
    </a>
    <a class="tile" href="https://repo.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#6366f1;"></span><span class="tile-goto">repo/</span></div>
      <div class="tile-name">Repo Explorer</div>
      <div class="tile-desc">Code browser, diffs &amp; service health</div>
    </a>
    <a class="tile" href="https://db.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#2563eb;"></span><span class="tile-goto">db/</span></div>
      <div class="tile-name">Firm DB Explorer</div>
      <div class="tile-desc">Multi-node SQLite, Postgres &amp; Redis</div>
    </a>
    <a class="tile" href="https://incidents.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#dc2626;"></span><span class="tile-goto">incidents/</span></div>
      <div class="tile-name">Incident Viewer</div>
      <div class="tile-desc">Runbooks, responders &amp; alert stream</div>
    </a>
    <a class="tile" href="https://koel.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#ec4899;"></span><span class="tile-goto">koel/</span></div>
      <div class="tile-name">Koel Music</div>
      <div class="tile-desc">Stream company audio &amp; music library</div>
    </a>
    <a class="tile" href="https://mail.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#3b82f6;"></span><span class="tile-goto">mail/</span></div>
      <div class="tile-name">SnappyMail</div>
      <div class="tile-desc">Firm-wide webmail client</div>
    </a>
    <a class="tile" href="https://cockpit.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#f59e0b;"></span><span class="tile-goto">cockpit/</span></div>
      <div class="tile-name">Cockpit Admin</div>
      <div class="tile-desc">Linux server performance &amp; storage</div>
    </a>
    <a class="tile" href="https://portainer.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#06b6d4;"></span><span class="tile-goto">portainer/</span></div>
      <div class="tile-name">Portainer CE</div>
      <div class="tile-desc">Docker containers, stacks &amp; images</div>
    </a>
    <a class="tile" href="https://user.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#8b5cf6;"></span><span class="tile-goto">users/</span></div>
      <div class="tile-name">User Directory</div>
      <div class="tile-desc">LLDAP users &amp; group accounts</div>
    </a>
    <a class="tile" href="https://opencode.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#6366f1;"></span><span class="tile-goto">opencode/</span></div>
      <div class="tile-name">OpenCode</div>
      <div class="tile-desc">Cloud VS Code web environment</div>
    </a>
    <a class="tile" href="https://mailpit.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#eab308;"></span><span class="tile-goto">mailpit/</span></div>
      <div class="tile-name">Mailpit</div>
      <div class="tile-desc">Developer email capture &amp; SMTP</div>
    </a>
    <a class="tile" href="https://auth.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#64748b;"></span><span class="tile-goto">auth/</span></div>
      <div class="tile-name">SSO Portal</div>
      <div class="tile-desc">Authelia Single Sign-On portal</div>
    </a>
    <a class="tile" href="https://firewall.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#10b981;"></span><span class="tile-goto">firewall/</span></div>
      <div class="tile-name">Firewall &amp; Proxy</div>
      <div class="tile-desc">AdGuard Home DNS &amp; Squid limits</div>
    </a>
    <a class="tile" href="https://status.rohan.run.place/">
      <div class="tile-top"><span class="dot" style="background:#10b981;"></span><span class="tile-goto">status/</span></div>
      <div class="tile-name">System Status</div>
      <div class="tile-desc">Live lightweight uptime monitor</div>
    </a>
    <a class="tile" href="/docs">
      <div class="tile-top"><span class="dot" style="background:#10b981;"></span><span class="tile-goto">/docs</span></div>
      <div class="tile-name">Firm Documentation</div>
      <div class="tile-desc">Browse &amp; query Memory docs API</div>
    </a>
  </div>

  <div class="util-grid">
    <div class="util-card">
      <h3>OAuth Callback Forwarder</h3>
      <p>Paste a <code>http://127.0.0.1:&lt;port&gt;/callback?...</code> URL from CLI logins to complete auth on the server.</p>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
        <input class="p-input" id="oauthUrl" type="text" placeholder="http://127.0.0.1:39391/callback?code=..." style="flex:1;min-width:190px;font-family:var(--rui-font-mono);font-size:11.5px;">
        <select class="p-input" id="oauthTarget" style="width:125px;">
          <option value="auto">Auto-detect</option>
          <option value="host">a1 host</option>
          <option value="workspace">My workspace</option>
        </select>
        <button id="oauthBtn" class="p-btn p-btn-primary" type="button" onclick="forwardOauth()">Complete</button>
      </div>
      <div id="oauthStatus" style="margin-top:6px;font-size:11.5px;display:none;"></div>
    </div>

    <div class="util-card">
      <h3>Sandbox Ports</h3>
      <p>Expose a service bound to <code>127.0.0.1</code> inside an OpenHands sandbox.</p>
      <div id="sandboxes" style="font-size:12px;color:var(--rui-text-muted);" aria-busy="true">
        <div class="rui-skel" style="width:45%;height:12px;margin:4px 0;"></div>
      </div>
    </div>
  </div>
</main>

<div class="p-toast" id="pToast" role="status" aria-live="polite"></div>

<script>
// Silent SSO pre-auth handshake
['https://auth.rohan.run.place/portal-sso-init','https://user.rohan.run.place/auth/sso-login','https://portainer.rohan.run.place/auth/sso-login','https://firewall.rohan.run.place/auth/sso-login'].forEach(u => {
  fetch(u, { method: 'GET', credentials: 'include', mode: 'no-cors' }).catch(() => {});
});

let toastTimer = null;
function showToast(msg, kind) {
  const el = document.getElementById('pToast');
  el.textContent = msg;
  el.className = 'p-toast show' + (kind ? ' ' + kind : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'p-toast'; }, 2800);
}
function esc(v) { return String(v || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function launchGoto() {
  const v = document.getElementById('quickGoto').value.trim();
  if (v) window.location.href = '/resolve-goto?keyword=' + encodeURIComponent(v);
}

// ---- Sandboxes ----
async function load() {
  const el = document.getElementById('sandboxes');
  try {
    const res = await fetch('/api/sandboxes');
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    if (!data.sandboxes || !data.sandboxes.length) { el.textContent = 'No OpenHands sandboxes found.'; return; }
    el.innerHTML = data.sandboxes.map(s => {
      const ports = s.ports.length
        ? s.ports.map(p => `<button class="p-btn" style="height:24px;font-size:11px;" data-sandbox="${esc(s.name)}" data-port="${p.port}">Open ${p.port}</button>`).join('')
        : '<span style="color:var(--rui-text-muted);font-size:11px;">no listening ports</span>';
      return `<div class="sandbox">
        <div class="sandbox-head"><span>${esc(s.short)}</span><span class="state-pill state-busy">${esc(s.status)}</span></div>
        <div class="ports">${ports}</div>
        <div class="custom"><input class="p-input" style="height:26px;width:96px;" type="number" min="1024" max="65535" placeholder="port" data-sandbox="${esc(s.name)}"><button class="p-btn open-custom" style="height:26px;font-size:11px;" data-sandbox="${esc(s.name)}">Open</button></div>
      </div>`;
    }).join('');
    el.querySelectorAll('button[data-port]').forEach(b => { b.onclick = () => expose(b.dataset.sandbox, b.dataset.port); });
    el.querySelectorAll('.open-custom').forEach(b => {
      b.onclick = () => { const inp = b.parentElement.querySelector('input'); if (inp.value) expose(b.dataset.sandbox, inp.value); };
    });
  } catch (err) {
    el.textContent = 'Failed to load sandboxes: ' + err.message;
  }
}
async function expose(sandbox, port) {
  const res = await fetch(`/api/sandboxes/${encodeURIComponent(sandbox)}/expose/${port}`, { method: 'POST' });
  if (!res.ok) { showToast(await res.text(), 'err'); return; }
  const data = await res.json();
  window.open(data.url, '_blank', 'noopener');
}

// ---- OAuth callback forwarder ----
async function forwardOauth() {
  const input = document.getElementById('oauthUrl');
  const target = document.getElementById('oauthTarget').value;
  const status = document.getElementById('oauthStatus');
  const btn = document.getElementById('oauthBtn');
  const url = input.value.trim();
  if (!url) {
    status.style.display = 'block';
    status.style.color = 'var(--rui-danger)';
    status.textContent = 'Paste the http://127.0.0.1:<port>/... callback URL.';
    return;
  }
  btn.disabled = true; btn.textContent = 'Sending...';
  status.style.display = 'block'; status.style.color = 'var(--rui-text-muted)';
  status.textContent = 'Forwarding to ' + target + '...';
  try {
    const res = await fetch('/api/oauth-callback', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url, target })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.ok) {
      status.style.color = 'var(--rui-success)';
      status.textContent = 'OK · ' + (data.message || 'Authorized') + ' (' + data.target + ')';
      input.value = '';
    } else {
      status.style.color = 'var(--rui-danger)';
      status.textContent = 'Error · ' + (data.detail || data.error || data.message || ('HTTP ' + res.status));
    }
  } catch (err) {
    status.style.color = 'var(--rui-danger)';
    status.textContent = 'Error · ' + err.message;
  } finally {
    btn.disabled = false; btn.textContent = 'Complete';
  }
}

// ---- Site Access Control (Internal-Only / Public + Multi-Select + Select All + Bulk Actions) ----
let accessSites = [];
let accessQuery = '';
let accessStateFilter = 'all';
let selectedHosts = new Set();
let lastCheckedIndex = null;

function getVisibleAccessSites() {
  const q = accessQuery;
  return accessSites.filter(s => {
    if (accessStateFilter === 'internal' && !s.internal) return false;
    if (accessStateFilter === 'public' && s.internal) return false;
    if (!q) return true;
    return s.label.toLowerCase().includes(q) || s.host.toLowerCase().includes(q);
  });
}

async function loadAccess(showFeedback) {
  let data;
  try {
    const res = await fetch('/api/access', { credentials: 'include' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    data = await res.json();
  } catch (e) {
    if (showFeedback) showToast('Failed to load access config: ' + e.message, 'err');
    return;
  }
  const map = {};
  (data.sites || []).forEach(s => { map[s.host] = s; });
  const gi = document.getElementById('gridInternal');
  const gp = document.getElementById('gridPublic');
  const isec = document.getElementById('internalSection');

  document.querySelectorAll('.tile').forEach(tile => {
    let host = '';
    try { host = new URL(tile.href, location.href).hostname; } catch (e) { return; }
    const s = map[host];
    if (!s) return;
    const top = tile.querySelector('.tile-top');
    let badge = tile.querySelector('.tile-internal');
    if (s.internal) {
      if (!badge) {
        badge = document.createElement('span');
        badge.className = 'tile-internal';
        badge.textContent = 'Internal';
        top.appendChild(badge);
      }
      if (gi && tile.parentElement !== gi) gi.appendChild(tile);
    } else {
      if (badge) badge.remove();
      if (gp && tile.parentElement !== gp) gp.appendChild(tile);
    }
  });
  if (isec && gi) isec.style.display = gi.querySelectorAll('.tile').length ? '' : 'none';

  if (data.admin) {
    renderAccess(data.sites || []);
    if (showFeedback) showToast('Access status refreshed', 'ok');
  }
}

function renderAccess(sites) {
  accessSites = sites || [];
  // Prune removed hosts from selection
  const valid = new Set(accessSites.map(s => s.host));
  selectedHosts = new Set(Array.from(selectedHosts).filter(h => valid.has(h)));

  const panel = document.getElementById('accessPanel');
  const nav = document.getElementById('hdrAccess');
  if (panel) panel.style.display = '';
  if (nav) nav.style.display = '';

  const filter = document.getElementById('accessFilter');
  if (filter && !filter.dataset.wired) {
    filter.dataset.wired = '1';
    filter.oninput = () => { accessQuery = filter.value.trim().toLowerCase(); paintAccessRows(); };
  }
  document.querySelectorAll('[data-state-filter]').forEach(btn => {
    if (btn.dataset.wired) return;
    btn.dataset.wired = '1';
    btn.onclick = () => {
      accessStateFilter = btn.dataset.stateFilter;
      document.querySelectorAll('[data-state-filter]').forEach(b => b.classList.toggle('active', b === btn));
      paintAccessRows();
    };
  });
  const selAll = document.getElementById('selectAllChk');
  if (selAll && !selAll.dataset.wired) {
    selAll.dataset.wired = '1';
    selAll.onchange = () => {
      const visible = getVisibleAccessSites();
      if (selAll.checked) visible.forEach(s => selectedHosts.add(s.host));
      else visible.forEach(s => selectedHosts.delete(s.host));
      paintAccessRows();
    };
  }
  paintAccessRows();
}

function updateBulkUI(visible) {
  const bar = document.getElementById('bulkBar');
  const cnt = document.getElementById('bulkCount');
  const selAll = document.getElementById('selectAllChk');
  const n = selectedHosts.size;
  if (cnt) cnt.textContent = `${n} site${n === 1 ? '' : 's'} selected`;
  if (bar) bar.classList.toggle('show', n > 0);
  if (selAll) {
    const visSel = visible.filter(s => selectedHosts.has(s.host)).length;
    selAll.checked = visible.length > 0 && visSel === visible.length;
    selAll.indeterminate = visSel > 0 && visSel < visible.length;
  }
}

function clearSelection() {
  selectedHosts.clear();
  lastCheckedIndex = null;
  paintAccessRows();
}

function paintAccessRows() {
  const body = document.getElementById('accessRows');
  if (!body) return;
  const rows = getVisibleAccessSites();
  const internalCount = accessSites.filter(s => s.internal).length;
  const publicCount = accessSites.length - internalCount;
  const count = document.getElementById('accessCount');
  if (count) count.textContent = `${rows.length} of ${accessSites.length} · ${internalCount} internal · ${publicCount} public`;

  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="5" style="padding:18px;text-align:center;color:var(--rui-text-muted);">No site matches this filter.</td></tr>';
    updateBulkUI(rows);
    return;
  }
  body.innerHTML = rows.map((s, idx) => {
    const checked = selectedHosts.has(s.host);
    return `<tr class="${checked ? 'is-selected' : ''}" data-row-host="${esc(s.host)}">
      <td class="chk-cell"><input type="checkbox" class="row-chk" data-host="${esc(s.host)}" data-idx="${idx}" ${checked ? 'checked' : ''} aria-label="Select ${esc(s.host)}"></td>
      <td class="name-cell">${esc(s.label)}</td>
      <td><a class="target-link" href="https://${esc(s.host)}/" target="_blank" rel="noopener">${esc(s.host)}</a></td>
      <td class="switch-cell"><label class="switch"><input type="checkbox" data-toggle-host="${esc(s.host)}" ${s.internal ? 'checked' : ''} aria-label="Toggle ${esc(s.host)} internal only"><span class="slider"></span></label></td>
      <td class="state-cell" data-state="${esc(s.host)}"><span class="state-pill ${s.internal ? 'state-internal' : 'state-public'}">${s.internal ? 'Internal only' : 'Public'}</span></td>
    </tr>`;
  }).join('');

  body.querySelectorAll('.row-chk').forEach(chk => {
    chk.onclick = (e) => {
      const idx = parseInt(chk.dataset.idx, 10);
      const host = chk.dataset.host;
      if (e.shiftKey && lastCheckedIndex !== null) {
        const lo = Math.min(lastCheckedIndex, idx);
        const hi = Math.max(lastCheckedIndex, idx);
        for (let i = lo; i <= hi; i++) {
          if (chk.checked) selectedHosts.add(rows[i].host);
          else selectedHosts.delete(rows[i].host);
        }
        paintAccessRows();
      } else {
        if (chk.checked) selectedHosts.add(host);
        else selectedHosts.delete(host);
        chk.closest('tr').classList.toggle('is-selected', chk.checked);
        updateBulkUI(rows);
      }
      lastCheckedIndex = idx;
    };
  });

  body.querySelectorAll('input[data-toggle-host]').forEach(inp => {
    inp.onchange = () => toggleAccess(inp);
  });
  updateBulkUI(rows);
}

async function toggleAccess(input) {
  const host = input.dataset.toggleHost;
  const want = input.checked;
  const cell = document.querySelector('[data-state="' + host + '"]');
  input.disabled = true;
  if (cell) cell.innerHTML = '<span class="state-pill state-busy">Saving...</span>';
  try {
    const res = await fetch('/api/access', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host, internal: want })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    showToast(`${host} -> ${want ? 'Internal only' : 'Public'}`, 'ok');
    await loadAccess(false);
  } catch (err) {
    input.checked = !want;
    if (cell) cell.innerHTML = `<span class="state-pill state-fail" title="${esc(err.message)}">Failed</span>`;
    showToast(`Failed to update ${host}: ${err.message}`, 'err');
  } finally {
    input.disabled = false;
  }
}

async function bulkSetAccess(internal) {
  const hosts = Array.from(selectedHosts);
  if (!hosts.length) return;
  const bi = document.getElementById('bulkInternalBtn');
  const bp = document.getElementById('bulkPublicBtn');
  if (bi) bi.disabled = true;
  if (bp) bp.disabled = true;
  hosts.forEach(h => {
    const cell = document.querySelector('[data-state="' + h + '"]');
    if (cell) cell.innerHTML = '<span class="state-pill state-busy">Applying...</span>';
  });
  try {
    const res = await fetch('/api/access/bulk', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hosts, internal })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    const n = (data.changed || []).length;
    showToast(`Updated ${n} site${n === 1 ? '' : 's'} -> ${internal ? 'Internal only' : 'Public'}`, 'ok');
    selectedHosts.clear();
    lastCheckedIndex = null;
    await loadAccess(false);
  } catch (err) {
    showToast('Bulk update failed: ' + err.message, 'err');
    await loadAccess(false);
  } finally {
    if (bi) bi.disabled = false;
    if (bp) bp.disabled = false;
  }
}

document.addEventListener('keydown', (e) => {
  if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes((document.activeElement || {}).tagName)) {
    const f = document.getElementById('accessFilter');
    if (f && document.getElementById('accessPanel').style.display !== 'none') {
      e.preventDefault();
      f.focus();
    }
  }
});

load();
loadAccess(false);
</script>
</body>
</html>
"""

STATUS_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>System Status | Rohan Run Place</title>
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui.css?v=20261221_global">
  <script>(function(){try{var c=document.cookie,s=c.indexOf("rui_theme=dark")!==-1?"dark":c.indexOf("rui_theme=light")!==-1?"light":localStorage.getItem("rui-theme"),t=(s==="dark"||s==="light")?s:(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");document.documentElement.setAttribute("data-theme",t);}catch(e){}})();</script>
<script src="https://ui.rohan.run.place/run-ui.js?v=20261221_global" defer></script>
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui-loader.css?v=20261219">
<script src="https://ui.rohan.run.place/run-ui-loader.js?v=20261219" defer></script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  :root {
    color-scheme: light;
    --bg: var(--rui-bg, #f8fafc);
    --panel: var(--rui-surface, #ffffff);
    --panel-hover: var(--rui-surface-subtle, #f1f5f9);
    --line: var(--rui-border, #e2e8f0);
    --text: var(--rui-text, #0f172a);
    --muted: var(--rui-text-muted, #64748b);
    --accent: var(--rui-primary, #2563eb);
    --accent-glow: rgba(37, 99, 235, 0.14);
    --green: var(--rui-success, #16a34a);
    --green-glow: rgba(22, 163, 74, 0.18);
    --yellow: var(--rui-warning, #d97706);
    --yellow-glow: rgba(217, 119, 6, 0.18);
    --red: var(--rui-danger, #dc2626);
    --red-glow: rgba(220, 38, 38, 0.18);
  }
  * { box-sizing: border-box; margin:0; padding:0; }
  body {
    font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    background-image: radial-gradient(circle at 50% 0%, rgba(56, 189, 248, 0.08) 0%, transparent 60%);
  }
  header {
    border-bottom: 1px solid var(--line);
    background: rgba(255, 255, 255, 0.92);
    backdrop-filter: blur(12px);
    position: sticky;
    top: 0;
    z-index: 50;
  }
  .header-inner {
    max-width: 1200px;
    margin: 0 auto;
    padding: 1rem 1.5rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    text-decoration: none;
    color: var(--text);
  }
  .brand-logo {
    width: 34px;
    height: 34px;
    border-radius: 9px;
    background: linear-gradient(135deg, #0284c7, #38bdf8);
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 800;
    color: #fff;
    font-size: 1.1rem;
    box-shadow: 0 0 16px var(--accent-glow);
  }
  .brand-title { font-weight: 700; font-size: 1.1rem; letter-spacing: -0.01em; }
  .brand-sub { font-size: 0.75rem; color: var(--muted); }
  .nav-actions { display: flex; align-items: center; gap: 0.85rem; }
  .btn-nav {
    color: var(--muted);
    font-size: 0.85rem;
    text-decoration: none;
    padding: 0.45rem 0.85rem;
    border-radius: 8px;
    border: 1px solid var(--line);
    background: rgba(30, 41, 59, 0.4);
    transition: all 0.2s;
  }
  .btn-nav:hover { color: #fff; border-color: var(--accent); }
  
  main {
    max-width: 1200px;
    margin: 0 auto;
    padding: 2.2rem 1.5rem 4rem;
    flex: 1;
    width: 100%;
  }

  /* Big Hero Status Banner */
  .hero-banner {
    background: linear-gradient(180deg, rgba(15, 23, 42, 0.95), rgba(15, 23, 42, 0.6));
    border: 1px solid var(--line);
    border-radius: 20px;
    padding: 1.8rem 2rem;
    margin-bottom: 2rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1.5rem;
    flex-wrap: wrap;
    position: relative;
    overflow: hidden;
  }
  .hero-banner::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0; height: 3px;
    background: linear-gradient(90deg, var(--green), var(--accent));
  }
  .hero-left { display: flex; align-items: center; gap: 1.25rem; }
  .status-pulse-circle {
    width: 48px;
    height: 48px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    position: relative;
  }
  .pulse-operational { background: var(--green-glow); color: var(--green); border: 2px solid var(--green); }
  .pulse-degraded { background: var(--yellow-glow); color: var(--yellow); border: 2px solid var(--yellow); }
  .pulse-down { background: var(--red-glow); color: var(--red); border: 2px solid var(--red); }
  
  .status-pulse-circle::after {
    content: '';
    position: absolute;
    width: 100%; height: 100%;
    border-radius: 50%;
    animation: ripple 2s infinite ease-out;
  }
  .pulse-operational::after { border: 2px solid var(--green); }
  .pulse-degraded::after { border: 2px solid var(--yellow); }
  .pulse-down::after { border: 2px solid var(--red); }

  @keyframes ripple {
    0% { transform: scale(1); opacity: 0.8; }
    100% { transform: scale(1.6); opacity: 0; }
  }

  .hero-text h1 { font-size: 1.5rem; font-weight: 700; letter-spacing: -0.02em; margin-bottom: 0.25rem; }
  .hero-text p { font-size: 0.88rem; color: var(--muted); }
  .hero-right { display: flex; align-items: center; gap: 1rem; }
  .refresh-btn {
    background: rgba(30, 41, 59, 0.7);
    border: 1px solid var(--line);
    color: var(--text);
    padding: 0.55rem 1.1rem;
    border-radius: 10px;
    font-size: 0.85rem;
    font-weight: 600;
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 0.5rem;
    transition: all 0.2s;
  }
  .refresh-btn:hover { background: var(--panel-hover); border-color: var(--accent); }
  .refresh-btn svg { width: 14px; height: 14px; transition: transform 0.4s ease; }
  .refresh-btn.spinning svg { transform: rotate(360deg); }

  /* Metrics Summary Row */
  .metrics-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 1rem;
    margin-bottom: 2.2rem;
  }
  .metric-card {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 1.3rem 1.5rem;
    transition: transform 0.2s;
  }
  .metric-card:hover { transform: translateY(-2px); border-color: rgba(56, 189, 248, 0.4); }
  .metric-title { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-bottom: 0.4rem; font-weight: 600; }
  .metric-val { font-size: 1.6rem; font-weight: 800; letter-spacing: -0.02em; display: flex; align-items: baseline; gap: 0.5rem; }
  .metric-unit { font-size: 0.85rem; color: var(--muted); font-weight: normal; }

  /* Section Controls */
  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 1.2rem;
    gap: 1rem;
    flex-wrap: wrap;
  }
  .section-head h2 { font-size: 1.15rem; font-weight: 700; letter-spacing: -0.01em; display: flex; align-items: center; gap: 0.5rem; }
  .filter-tabs { display: flex; gap: 0.4rem; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 0.25rem; }
  .filter-btn {
    background: transparent;
    border: none;
    color: var(--muted);
    padding: 0.4rem 0.85rem;
    border-radius: 7px;
    font-size: 0.8rem;
    cursor: pointer;
    font-weight: 500;
    transition: all 0.15s;
  }
  .filter-btn.active, .filter-btn:hover { color: #fff; background: rgba(56, 189, 248, 0.15); }

  /* Services Grid */
  .services-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
    gap: 1rem;
    margin-bottom: 3rem;
  }
  .service-card {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 1.3rem;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    transition: all 0.2s;
    text-decoration: none;
    color: var(--text);
  }
  .service-card:hover {
    border-color: var(--accent);
    background: var(--panel-hover);
    transform: translateY(-2px);
    box-shadow: 0 10px 24px rgba(0, 0, 0, 0.4);
  }
  .card-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 0.75rem; margin-bottom: 0.8rem; }
  .card-identity { display: flex; align-items: center; gap: 0.75rem; }
  .service-icon {
    width: 38px; height: 38px; border-radius: 10px; background: rgba(30, 41, 59, 0.8);
    display: flex; align-items: center; justify-content: center; font-size: 1.1rem;
    border: 1px solid rgba(255, 255, 255, 0.05);
  }
  .service-title { font-weight: 700; font-size: 0.95rem; }
  .service-cat { font-size: 0.72rem; color: var(--muted); }
  
  .status-pill {
    font-size: 0.72rem;
    font-weight: 600;
    padding: 0.2rem 0.55rem;
    border-radius: 999px;
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
  }
  .pill-operational { background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.3); }
  .pill-degraded { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.3); }
  .pill-down { background: rgba(239, 68, 68, 0.15); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.3); }
  .dot-indicator { width: 6px; height: 6px; border-radius: 50%; }
  .pill-operational .dot-indicator { background: #34d399; }
  .pill-degraded .dot-indicator { background: #fbbf24; }
  .pill-down .dot-indicator { background: #f87171; }

  .service-desc { font-size: 0.8rem; color: var(--muted); margin-bottom: 1rem; line-height: 1.4; flex: 1; }
  .card-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
    padding-top: 0.8rem;
    border-top: 1px solid rgba(255, 255, 255, 0.04);
    font-size: 0.75rem;
  }
  .goto-badge {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    background: rgba(56, 189, 248, 0.12);
    color: var(--accent);
    padding: 0.15rem 0.45rem;
    border-radius: 6px;
    border: 1px solid rgba(56, 189, 248, 0.25);
  }
  .latency-badge {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    color: var(--muted);
  }
  .latency-fast { color: #34d399; }
  .latency-med { color: #38bdf8; }
  .latency-slow { color: #fbbf24; }

  /* Containers Table */
  .container-section {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 18px;
    padding: 1.5rem;
    margin-bottom: 3rem;
  }
  .table-responsive { overflow-x: auto; margin-top: 1rem; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; text-align: left; }
  th { padding: 0.75rem 1rem; color: var(--muted); border-bottom: 1px solid var(--line); font-weight: 600; text-transform: uppercase; font-size: 0.72rem; letter-spacing: 0.05em; }
  td { padding: 0.85rem 1rem; border-bottom: 1px solid rgba(255, 255, 255, 0.03); }
  tr:last-child td { border-bottom: none; }
  .c-name { font-family: 'JetBrains Mono', monospace; font-weight: 600; color: #fff; }
  .c-image { font-family: 'JetBrains Mono', monospace; color: var(--muted); font-size: 0.76rem; }

  footer {
    border-top: 1px solid var(--line);
    padding: 1.5rem;
    text-align: center;
    font-size: 0.8rem;
    color: var(--muted);
  }
  footer a { color: var(--accent); text-decoration: none; }
</style>
</head>
<body>

<header>
  <div class="header-inner">
    <a href="/" class="brand">
      <div class="brand-logo">R</div>
      <div>
        <div class="brand-title">Rohan Run Place</div>
        <div class="brand-sub">Infrastructure & App Status</div>
      </div>
    </a>
    <div class="nav-actions">
      <a href="https://internal.rohan.run.place/" class="btn-nav">Internal Hub</a>
      <a href="https://goto.rohan.run.place/" class="btn-nav">In-House Gotos</a>
    </div>
  </div>
</header>

<main>
  <!-- Hero Banner -->
  <div class="hero-banner" id="heroBanner">
    <div class="hero-left">
      <div class="status-pulse-circle pulse-operational" id="pulseCircle">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"></polyline></svg>
      </div>
      <div class="hero-text">
        <h1 id="heroTitle">All Systems Operational</h1>
        <p id="heroDesc">All internal applications and core homelab microservices are functioning smoothly.</p>
      </div>
    </div>
    <div class="hero-right">
      <button class="refresh-btn" id="refreshBtn" onclick="manualRefresh()">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"></polyline><polyline points="1 20 1 14 7 14"></polyline><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"></path></svg>
        <span id="refreshLabel">Refresh</span>
      </button>
    </div>
  </div>

  <!-- Metrics Grid -->
  <div class="metrics-grid">
    <div class="metric-card">
      <div class="metric-title">Services Monitored</div>
      <div class="metric-val" id="metricServices">--<span class="metric-unit">Operational</span></div>
    </div>
    <div class="metric-card">
      <div class="metric-title">Average Latency</div>
      <div class="metric-val" id="metricLatency">--<span class="metric-unit">ms response</span></div>
    </div>
    <div class="metric-card">
      <div class="metric-title">Host Containers</div>
      <div class="metric-val" id="metricContainers">--<span class="metric-unit">Docker units</span></div>
    </div>
    <div class="metric-card">
      <div class="metric-title">System Region</div>
      <div class="metric-val" style="font-size:1.25rem; font-weight:700;">Host a1 <span class="metric-unit">Oracle OCI</span></div>
    </div>
  </div>

  <!-- Services Section -->
  <div class="section-head">
    <h2>
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect><rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect><line x1="6" y1="6" x2="6.01" y2="6"></line><line x1="6" y1="18" x2="6.01" y2="18"></line></svg>
      Homelab Applications & Endpoints
    </h2>
    <div class="filter-tabs">
      <button class="filter-btn active" onclick="setFilter('all', this)">All</button>
      <button class="filter-btn" onclick="setFilter('Identity', this)">Identity</button>
      <button class="filter-btn" onclick="setFilter('Infrastructure', this)">Infra</button>
      <button class="filter-btn" onclick="setFilter('Communication', this)">Mail</button>
      <button class="filter-btn" onclick="setFilter('AI & Dev', this)">AI & Dev</button>
      <button class="filter-btn" onclick="setFilter('Entertainment', this)">Media</button>
    </div>
  </div>

  <div class="services-grid" id="servicesGrid">
    <div style="grid-column:1/-1; display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:1rem;" aria-busy="true" aria-label="Loading live status data">
      <div class="rui-skel rui-skel-card" aria-hidden="true"></div>
      <div class="rui-skel rui-skel-card" aria-hidden="true"></div>
      <div class="rui-skel rui-skel-card" aria-hidden="true"></div>
      <div class="rui-skel rui-skel-card" aria-hidden="true"></div>
    </div>
  </div>

  <!-- Auto-Discovered Containers Table -->
  <div class="container-section">
    <div class="section-head" style="margin-bottom:0.5rem;">
      <h2>
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>
        Auto-Discovered Docker Containers (<span id="containerCount">0</span>)
      </h2>
      <span style="font-size:0.75rem; color:var(--muted);">Auto-registers live containers via socket proxy</span>
    </div>
    <div class="table-responsive">
      <table>
        <thead>
          <tr>
            <th>Container</th>
            <th>Image</th>
            <th>State</th>
            <th>Health Check</th>
            <th>Container ID</th>
          </tr>
        </thead>
        <tbody id="containersBody">
          <tr><td colspan="5" style="text-align:center; color:var(--muted);">Inspecting Docker host…</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</main>

<footer>
  Rohan Run Place • Live Homelab Health Monitor • Automatically refreshed every 20s
</footer>

<script>
let currentFilter = 'all';
let allServices = [];

function esc(v) { return String(v||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

async function fetchStatus() {
  const btn = document.getElementById('refreshBtn');
  btn.classList.add('spinning');
  try {
    const res = await fetch('/api/status-data');
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    renderData(data);
  } catch (err) {
    console.error("Failed to load status:", err);
  } finally {
    setTimeout(() => btn.classList.remove('spinning'), 500);
  }
}

function manualRefresh() {
  fetchStatus();
}

function setFilter(cat, btn) {
  currentFilter = cat;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderServices();
}

function renderData(data) {
  // Hero banner
  const isAllGood = data.overall_status === 'operational';
  const pulse = document.getElementById('pulseCircle');
  pulse.className = 'status-pulse-circle ' + (isAllGood ? 'pulse-operational' : (data.overall_status === 'degraded' ? 'pulse-degraded' : 'pulse-down'));
  
  document.getElementById('heroTitle').textContent = isAllGood ? 'All Systems Operational' : (data.overall_status === 'degraded' ? 'Partial System Degradation' : 'System Outage Detected');
  document.getElementById('heroDesc').textContent = `Checked ${data.total_services} services and ${data.containers.length} containers at ${data.time_str}.`;

  // Metrics
  document.getElementById('metricServices').innerHTML = `${data.operational_services}/${data.total_services} <span class="metric-unit">Operational</span>`;
  document.getElementById('metricLatency').innerHTML = `${data.avg_latency_ms} <span class="metric-unit">ms avg</span>`;
  document.getElementById('metricContainers').innerHTML = `${data.containers.length} <span class="metric-unit">Running</span>`;
  document.getElementById('containerCount').textContent = data.containers.length;

  allServices = data.services || [];
  renderServices();
  renderContainers(data.containers || []);
}

function renderServices() {
  const grid = document.getElementById('servicesGrid');
  const filtered = currentFilter === 'all' ? allServices : allServices.filter(s => (s.category||'').toLowerCase().includes(currentFilter.toLowerCase()));
  
  if (!filtered.length) {
    grid.innerHTML = '<div style="grid-column:1/-1; text-align:center; padding:2rem; color:var(--muted);">No matching services found.</div>';
    return;
  }

  grid.innerHTML = filtered.map(s => {
    const isOp = s.status === 'operational';
    const isDeg = s.status === 'degraded';
    const pillClass = isOp ? 'pill-operational' : (isDeg ? 'pill-degraded' : 'pill-down');
    const pillText = isOp ? 'Operational' : (isDeg ? 'Degraded' : 'Offline');
    
    let latClass = 'latency-fast';
    if (s.latency_ms > 250) latClass = 'latency-slow';
    else if (s.latency_ms > 100) latClass = 'latency-med';

    const cState = s.container ? `<span style="font-size:0.7rem; color:var(--muted);">• ${esc(s.container.name)}</span>` : '';

    return `
      <a class="service-card" href="${esc(s.target_url)}" target="_blank">
        <div>
          <div class="card-top">
            <div class="card-identity">
              <div class="service-icon">🌐</div>
              <div>
                <div class="service-title">${esc(s.title)}</div>
                <div class="service-cat">${esc(s.category)} ${cState}</div>
              </div>
            </div>
            <span class="status-pill ${pillClass}">
              <span class="dot-indicator"></span>
              ${pillText}
            </span>
          </div>
          <div class="service-desc">${esc(s.description || 'Core homelab service')}</div>
        </div>
        <div class="card-footer">
          <span class="goto-badge">${esc(s.keyword)}/</span>
          <span class="latency-badge ${latClass}">${s.latency_ms}ms</span>
        </div>
      </a>
    `;
  }).join('');
}

function renderContainers(containers) {
  const tbody = document.getElementById('containersBody');
  if (!containers.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; color:var(--muted);">No containers found.</td></tr>';
    return;
  }

  tbody.innerHTML = containers.map(c => {
    const isRunning = c.status === 'running';
    const stateBadge = isRunning 
      ? '<span style="color:#34d399; font-weight:600;">● running</span>' 
      : '<span style="color:#94a3b8;">○ ' + esc(c.status) + '</span>';
    
    let healthBadge = '<span style="color:var(--muted); font-size:0.75rem;">none</span>';
    if (c.health === 'healthy') healthBadge = '<span style="color:#34d399; font-size:0.75rem; font-weight:600;">✓ healthy</span>';
    else if (c.health === 'unhealthy') healthBadge = '<span style="color:#f87171; font-size:0.75rem; font-weight:600;">✗ unhealthy</span>';

    return `
      <tr>
        <td class="c-name">${esc(c.name)}</td>
        <td class="c-image">${esc(c.image)}</td>
        <td>${stateBadge}</td>
        <td>${healthBadge}</td>
        <td style="font-family:'JetBrains Mono',monospace; font-size:0.75rem; color:var(--muted);">${esc(c.id)}</td>
      </tr>
    `;
  }).join('');
}

// Initial fetch & loop every 20 seconds
fetchStatus();
setInterval(fetchStatus, 20000);
</script>
</body>
</html>
"""

GOTOS_HTML = """<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>In-House DNS &amp; Gotos — rohan.run.place</title>
<link rel="icon" href="https://ui.rohan.run.place/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui.css?v=20261221_global">
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui-loader.css?v=20261219">
<script>
(function(){
  try {
    var _c = document.cookie;
    var s = _c.indexOf('rui_theme=dark') !== -1 ? 'dark' : _c.indexOf('rui_theme=light') !== -1 ? 'light' : localStorage.getItem('rui-theme');
    var t = (s === 'dark' || s === 'light')
      ? s
      : (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    document.documentElement.setAttribute('data-theme', t);
  } catch (e) {}
})();
</script>
<script src="https://ui.rohan.run.place/run-ui.js?v=20261221_global" defer></script>
<script src="https://ui.rohan.run.place/run-ui-loader.js?v=20261219" defer></script>
<style>
  /* Compact High-Density Override — strictly consumes RunUI v1.1 --rui-* tokens */
  body {
    margin: 0;
    background: var(--rui-bg);
    color: var(--rui-text);
    font-family: var(--rui-font-sans);
    font-size: 13px;
    line-height: 1.4;
  }

  /* Slim 48px Sticky Navbar */
  .goto-nav {
    position: sticky;
    top: 0;
    z-index: 60;
    height: 48px;
    padding: 0 20px;
    background: var(--rui-surface);
    border-bottom: 1px solid var(--rui-border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .goto-brand {
    display: flex;
    align-items: center;
    gap: 9px;
    color: var(--rui-text);
    text-decoration: none;
    min-width: 0;
  }
  .goto-brand-icon {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    background: var(--rui-primary);
    color: #ffffff;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .goto-brand-title {
    font-size: 14px;
    font-weight: 700;
    letter-spacing: -0.015em;
    color: var(--rui-text);
    white-space: nowrap;
  }
  .goto-brand-sub {
    font-size: 11px;
    color: var(--rui-text-muted);
    font-family: var(--rui-font-mono);
    white-space: nowrap;
  }
  .nav-right {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .nav-link {
    padding: 5px 9px;
    border-radius: 6px;
    font-size: 12.5px;
    font-weight: 500;
    color: var(--rui-text-secondary);
    text-decoration: none;
    white-space: nowrap;
    transition: background 120ms ease, color 120ms ease;
  }
  .nav-link:hover {
    background: var(--rui-surface-subtle);
    color: var(--rui-text);
  }
  .rui-user-badge {
    padding: 2px 9px 2px 3px;
    background: var(--rui-surface-subtle);
    border: 1px solid var(--rui-border);
    border-radius: 9999px;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    text-decoration: none;
    color: var(--rui-text);
  }
  .rui-user-badge:hover { border-color: var(--rui-border-hover); }
  .rui-avatar-img { width: 24px; height: 24px; border-radius: 9999px; object-fit: cover; border: 1px solid var(--rui-primary-border); }
  .rui-user-name { font-size: 12px; font-weight: 600; color: var(--rui-text); line-height: 1.1; }
  .rui-user-role { font-size: 10px; color: var(--rui-text-muted); line-height: 1.1; }

  /* Wide High-Density Shell */
  .goto-main {
    max-width: 1440px;
    margin: 0 auto;
    padding: 12px 20px 28px;
  }

  /* Row 1: Title + Inline KPI Pills + Add CTA */
  .top-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }
  .top-left {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    min-width: 0;
  }
  .top-title {
    margin: 0;
    font-size: 16px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--rui-text);
    white-space: nowrap;
  }
  .kpi-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border-radius: 9999px;
    background: var(--rui-surface);
    border: 1px solid var(--rui-border);
    font-size: 11.5px;
    color: var(--rui-text-secondary);
    white-space: nowrap;
  }
  .kpi-pill code {
    font-family: var(--rui-font-mono);
    font-size: 11px;
    color: var(--rui-text);
  }
  .kpi-dot {
    width: 6px;
    height: 6px;
    border-radius: 9999px;
    background: var(--rui-success);
    flex-shrink: 0;
  }
  .kpi-dot-info { background: var(--rui-primary); }

  .btn-primary-sm {
    height: 30px;
    padding: 0 12px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--rui-primary);
    color: #ffffff;
    font-family: var(--rui-font-sans);
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
    transition: background 120ms ease;
  }
  .btn-primary-sm:hover { background: var(--rui-primary-hover); }

  .btn-secondary-sm {
    height: 30px;
    padding: 0 11px;
    border-radius: 7px;
    border: 1px solid var(--rui-border);
    background: var(--rui-surface);
    color: var(--rui-text-secondary);
    font-family: var(--rui-font-sans);
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
    transition: background 120ms ease, border-color 120ms ease, color 120ms ease;
  }
  .btn-secondary-sm:hover {
    background: var(--rui-surface-subtle);
    border-color: var(--rui-border-hover);
    color: var(--rui-text);
  }

  /* Row 2: Unified Search + Inline Filter Pills + Inline DNS Tester */
  .ctrl-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    padding: 7px 10px;
    background: var(--rui-surface);
    border: 1px solid var(--rui-border);
    border-bottom: none;
    border-radius: 10px 10px 0 0;
  }
  .search-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    height: 30px;
    padding: 0 9px;
    width: 260px;
    max-width: 100%;
    background: var(--rui-code-bg);
    border: 1px solid var(--rui-border);
    border-radius: 6px;
    color: var(--rui-text-subtle);
    flex-shrink: 0;
    transition: border-color 120ms ease, box-shadow 120ms ease;
  }
  .search-wrap:focus-within {
    border-color: var(--rui-primary);
    box-shadow: 0 0 0 2px var(--rui-primary-ring);
    color: var(--rui-primary);
  }
  .search-wrap input {
    border: 0;
    outline: none;
    background: transparent;
    color: var(--rui-text);
    font-family: var(--rui-font-sans);
    font-size: 12.5px;
    width: 100%;
  }
  .search-wrap input::placeholder { color: var(--rui-text-subtle); }
  .kbd {
    font-family: var(--rui-font-mono);
    font-size: 10px;
    padding: 0 4px;
    border-radius: 3px;
    border: 1px solid var(--rui-border);
    color: var(--rui-text-subtle);
    background: var(--rui-surface);
  }

  .filter-pills {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
    flex: 1;
    min-width: 160px;
  }
  .cat-pill {
    height: 24px;
    padding: 0 8px;
    border-radius: 9999px;
    border: 1px solid var(--rui-border);
    background: transparent;
    color: var(--rui-text-muted);
    font-family: var(--rui-font-sans);
    font-size: 11.5px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: all 100ms ease;
  }
  .cat-pill:hover {
    color: var(--rui-text);
    border-color: var(--rui-border-hover);
    background: var(--rui-surface-subtle);
  }
  .cat-pill.active {
    background: var(--rui-primary-soft);
    border-color: var(--rui-primary-border);
    color: var(--rui-primary);
    font-weight: 600;
  }

  .dns-inline {
    display: flex;
    align-items: center;
    gap: 5px;
    margin-left: auto;
    flex-shrink: 0;
  }
  .dns-inline input {
    height: 30px;
    width: 155px;
    padding: 0 8px;
    background: var(--rui-code-bg);
    border: 1px solid var(--rui-border);
    border-radius: 6px;
    color: var(--rui-text);
    font-family: var(--rui-font-mono);
    font-size: 11.5px;
    outline: none;
  }
  .dns-inline input::placeholder { color: var(--rui-text-subtle); }
  .dns-inline input:focus {
    border-color: var(--rui-primary);
    box-shadow: 0 0 0 2px var(--rui-primary-ring);
  }

  #testResult {
    display: none;
    padding: 6px 12px;
    background: var(--rui-code-bg);
    border-left: 1px solid var(--rui-border);
    border-right: 1px solid var(--rui-border);
    border-top: 1px solid var(--rui-border);
    font-family: var(--rui-font-mono);
    font-size: 11.5px;
    color: var(--rui-text);
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  #testResult.show { display: flex; }

  /* Dense Data Table */
  .table-wrap {
    background: var(--rui-surface);
    border: 1px solid var(--rui-border);
    border-radius: 0 0 10px 10px;
    overflow: hidden;
  }
  .table-scroll { width: 100%; overflow-x: auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    text-align: left;
    min-width: 720px;
  }
  thead th {
    background: var(--rui-surface-subtle);
    padding: 7px 12px;
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--rui-text-muted);
    border-bottom: 1px solid var(--rui-border);
    white-space: nowrap;
  }
  tbody td {
    padding: 6px 12px;
    border-bottom: 1px solid var(--rui-border);
    vertical-align: middle;
    color: var(--rui-text);
    font-size: 12.5px;
  }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover td { background: var(--rui-surface-hover); }

  .goto-chip {
    display: inline-flex;
    align-items: center;
    font-family: var(--rui-font-mono);
    font-size: 12px;
    font-weight: 600;
    color: var(--rui-primary);
    background: var(--rui-primary-soft);
    border: 1px solid var(--rui-primary-border);
    padding: 2px 7px;
    border-radius: 5px;
    text-decoration: none;
    white-space: nowrap;
    transition: all 100ms ease;
  }
  .goto-chip:hover {
    background: var(--rui-primary);
    border-color: var(--rui-primary);
    color: #ffffff;
  }
  .svc-cell { max-width: 340px; }
  .svc-line { display: flex; align-items: baseline; gap: 7px; min-width: 0; }
  .svc-title { font-weight: 600; color: var(--rui-text); white-space: nowrap; }
  .svc-desc {
    font-size: 11.5px;
    color: var(--rui-text-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
  }
  .target-link {
    font-family: var(--rui-font-mono);
    font-size: 11.5px;
    color: var(--rui-text-secondary);
    text-decoration: none;
    display: block;
    max-width: 380px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .target-link:hover { color: var(--rui-primary); text-decoration: underline; }
  .cat-badge {
    display: inline-block;
    font-size: 11px;
    font-weight: 500;
    padding: 1px 7px;
    border-radius: 9999px;
    background: var(--rui-surface-subtle);
    color: var(--rui-text-secondary);
    border: 1px solid var(--rui-border);
    white-space: nowrap;
  }

  /* Icon-First Actions (RunUI Standard) */
  .actions-cell { text-align: right; white-space: nowrap; width: 1%; }
  .icon-actions { display: inline-flex; align-items: center; gap: 2px; }
  .ico-btn {
    width: 26px;
    height: 26px;
    padding: 0;
    border: 0;
    border-radius: 5px;
    background: transparent;
    color: var(--rui-text-muted);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    text-decoration: none;
    transition: background 100ms ease, color 100ms ease;
  }
  .ico-btn:hover {
    background: var(--rui-surface-subtle);
    color: var(--rui-text);
  }
  .ico-btn.copied { color: var(--rui-success); background: var(--rui-success-bg); }
  .ico-btn.del:hover { color: var(--rui-danger); background: var(--rui-danger-bg); }

  .table-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 6px 12px;
    font-size: 11.5px;
    color: var(--rui-text-muted);
    background: var(--rui-surface-subtle);
    border-top: 1px solid var(--rui-border);
  }

  /* Modal */
  .modal-overlay {
    position: fixed;
    inset: 0;
    background: var(--rui-backdrop);
    backdrop-filter: blur(4px);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 16px;
    z-index: 120;
  }
  .modal-overlay.active { display: flex; }
  .modal {
    background: var(--rui-surface);
    border: 1px solid var(--rui-border);
    border-radius: 12px;
    width: 100%;
    max-width: 460px;
    padding: 18px 20px;
    box-shadow: var(--rui-shadow-md);
  }
  .modal-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 14px;
  }
  .modal h3 { margin: 0; font-size: 15px; font-weight: 700; color: var(--rui-text); }
  .form-group { margin-bottom: 11px; }
  .form-group label {
    display: block;
    font-size: 12px;
    color: var(--rui-text-secondary);
    margin-bottom: 4px;
    font-weight: 600;
  }
  .form-group input,
  .form-group select {
    width: 100%;
    height: 34px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid var(--rui-border);
    background: var(--rui-code-bg);
    color: var(--rui-text);
    font-family: var(--rui-font-sans);
    font-size: 13px;
    outline: none;
  }
  .form-group input::placeholder { color: var(--rui-text-subtle); }
  .form-group input:focus,
  .form-group select:focus {
    border-color: var(--rui-primary);
    box-shadow: 0 0 0 2px var(--rui-primary-ring);
  }
  .modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 14px;
    padding-top: 12px;
    border-top: 1px solid var(--rui-border);
  }

  /* Toast */
  .goto-toast {
    position: fixed;
    bottom: 16px;
    right: 16px;
    z-index: 200;
    background: var(--rui-surface);
    color: var(--rui-text);
    border: 1px solid var(--rui-border);
    border-radius: 8px;
    padding: 8px 13px;
    font-size: 12.5px;
    font-weight: 500;
    box-shadow: var(--rui-shadow-md);
    opacity: 0;
    transform: translateY(8px);
    pointer-events: none;
    transition: opacity 150ms ease, transform 150ms ease;
  }
  .goto-toast.show { opacity: 1; transform: translateY(0); }
  .goto-toast.ok { border-color: var(--rui-success-border); color: var(--rui-success); }
  .goto-toast.err { border-color: var(--rui-danger-border); color: var(--rui-danger); }

  @media (max-width: 900px) {
    .goto-nav { padding: 0 12px; }
    .nav-link.hide-sm, .goto-brand-sub { display: none; }
    .goto-main { padding: 10px 12px 24px; }
    .search-wrap { width: 100%; }
    .dns-inline { margin-left: 0; width: 100%; }
    .dns-inline input { flex: 1; width: auto; }
  }
</style>
</head>
<body>
<header class="goto-nav">
  <a class="goto-brand" href="/">
    <span class="goto-brand-icon" aria-hidden="true">
      <svg width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" viewBox="0 0 24 24"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>
    </span>
    <span class="goto-brand-title">In-House DNS &amp; Gotos</span>
    <span class="goto-brand-sub">goto.rohan.run.place</span>
  </a>
  <div class="nav-right">
    <a class="nav-link hide-sm" href="https://myapps.rohan.run.place/">MyApps</a>
    <a class="nav-link hide-sm" href="https://internal.rohan.run.place/docs">Docs</a>
    <a class="nav-link hide-sm" href="https://repo.rohan.run.place/">Repos</a>
    <a class="nav-link hide-sm" href="https://auth.rohan.run.place/">SSO</a>
    <button type="button" class="rui-theme-toggle" data-rui-theme-toggle aria-label="Toggle theme">
      <svg data-rui-theme-icon width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"></svg>
      <span data-rui-theme-label>Dark</span>
    </button>
    <a class="rui-user-badge" href="https://auth.rohan.run.place/whoami" data-rui-user-badge>
      <img class="rui-avatar-img" src="https://auth.rohan.run.place/whoami/avatar" alt="__USER__">
      <div>
        <div class="rui-user-name">__USER__</div>
        <div class="rui-user-role">...</div>
      </div>
    </a>
  </div>
</header>

<main class="goto-main">
  <div class="top-strip">
    <div class="top-left">
      <h1 class="top-title">Shortlinks &amp; Internal DNS</h1>
      <span class="kpi-pill" title="In-house DNS resolver (UDP/TCP)"><span class="kpi-dot"></span>DNS <code>172.30.0.4:53</code></span>
      <span class="kpi-pill" title="Automatic IP authentication across workspaces"><span class="kpi-dot"></span>SSO IP Auth</span>
      <span class="kpi-pill" title="Upstream DNS forwarders"><span class="kpi-dot kpi-dot-info"></span>Upstreams <code>1.1.1.1, 8.8.8.8</code></span>
    </div>
    <button class="btn-primary-sm" type="button" onclick="openModal()">
      <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.4" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>
      Add Goto
    </button>
  </div>

  <div class="ctrl-bar">
    <div class="search-wrap">
      <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>
      <input type="text" id="searchInput" placeholder="Filter gotos, services, URLs..." oninput="applyFilters()">
      <span class="kbd">/</span>
    </div>
    <div class="filter-pills" id="catPills"></div>
    <form class="dns-inline" onsubmit="event.preventDefault();testDns();">
      <input type="text" id="testHost" placeholder="DNS lookup (e.g. koel, myai)" aria-label="DNS hostname lookup">
      <button class="btn-secondary-sm" type="submit" title="Resolve hostname via 172.30.0.4:53">Resolve</button>
    </form>
  </div>
  <div id="testResult"></div>

  <div class="table-wrap">
    <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th style="width:140px;">Short Name</th>
            <th>Service &amp; Description</th>
            <th>Destination URL</th>
            <th style="width:120px;">Category</th>
            <th style="text-align:right;width:96px;">Actions</th>
          </tr>
        </thead>
        <tbody id="gotosBody">
          <tr aria-hidden="true"><td><div class="rui-skel" style="width:70px;height:12px"></div></td><td><div class="rui-skel" style="width:65%;height:12px"></div></td><td><div class="rui-skel" style="width:85%;height:12px"></div></td><td><div class="rui-skel" style="width:64px;height:12px"></div></td><td><div class="rui-skel" style="width:68px;height:12px;margin-left:auto"></div></td></tr>
          <tr aria-hidden="true"><td><div class="rui-skel" style="width:62px;height:12px"></div></td><td><div class="rui-skel" style="width:52%;height:12px"></div></td><td><div class="rui-skel" style="width:74%;height:12px"></div></td><td><div class="rui-skel" style="width:72px;height:12px"></div></td><td><div class="rui-skel" style="width:68px;height:12px;margin-left:auto"></div></td></tr>
          <tr aria-hidden="true"><td><div class="rui-skel" style="width:80px;height:12px"></div></td><td><div class="rui-skel" style="width:58%;height:12px"></div></td><td><div class="rui-skel" style="width:80%;height:12px"></div></td><td><div class="rui-skel" style="width:60px;height:12px"></div></td><td><div class="rui-skel" style="width:68px;height:12px;margin-left:auto"></div></td></tr>
        </tbody>
      </table>
    </div>
    <div class="table-foot">
      <span id="gotoCount">Loading gotos...</span>
      <span>Press <span class="kbd">/</span> to search · <span class="kbd">Esc</span> to close dialog</span>
    </div>
  </div>
</main>

<div class="modal-overlay" id="addModal" onclick="if(event.target===this)closeModal()">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
    <div class="modal-head">
      <h3 id="modalTitle">Add Firm-Wide Goto Link</h3>
      <button type="button" class="ico-btn" onclick="closeModal()" aria-label="Close">
        <svg width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M18 6 6 18M6 6l12 12"/></svg>
      </button>
    </div>
    <form id="gotoForm" onsubmit="saveGoto(event)">
      <div class="form-group">
        <label for="mKeyword">Goto Keyword (Short Name)</label>
        <input type="text" id="mKeyword" placeholder="e.g. docs, jira, hub, wiki" required pattern="[a-zA-Z0-9_-]+" title="Alphanumeric with dashes/underscores only">
      </div>
      <div class="form-group">
        <label for="mTarget">Target Destination URL</label>
        <input type="url" id="mTarget" placeholder="https://example.com/ or internal URL" required>
      </div>
      <div class="form-group">
        <label for="mTitle">Service Title</label>
        <input type="text" id="mTitle" placeholder="e.g. Company Documentation" required>
      </div>
      <div class="form-group">
        <label for="mDesc">Description (Optional)</label>
        <input type="text" id="mDesc" placeholder="Brief note on what this service is">
      </div>
      <div class="form-group">
        <label for="mCat">Category</label>
        <select id="mCat">
          <option value="Internal">Internal</option>
          <option value="Infrastructure">Infrastructure</option>
          <option value="AI & Dev">AI &amp; Dev</option>
          <option value="Communication">Communication</option>
          <option value="Entertainment">Entertainment</option>
          <option value="External">External</option>
        </select>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn-secondary-sm" onclick="closeModal()">Cancel</button>
        <button type="submit" class="btn-primary-sm">Save Goto</button>
      </div>
    </form>
  </div>
</div>

<div class="goto-toast" id="gotoToast" role="status" aria-live="polite"></div>

<script>
let allGotos = [];
let activeCat = 'ALL';
let toastTimer = null;

const ICON_COPY = '<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>';
const ICON_CHECK = '<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.4" viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></svg>';
const ICON_OPEN = '<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>';
const ICON_DEL = '<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>';

function esc(v) {
  return String(v || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showToast(msg, kind) {
  const el = document.getElementById('gotoToast');
  el.textContent = msg;
  el.className = 'goto-toast show' + (kind ? ' ' + kind : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'goto-toast'; }, 2200);
}

function renderCatPills() {
  const cats = Array.from(new Set(allGotos.map(g => g.category || 'Other'))).sort();
  const box = document.getElementById('catPills');
  box.innerHTML = '';
  const items = [['ALL', `All ${allGotos.length}`]];
  for (const c of cats) {
    const cnt = allGotos.filter(g => (g.category || 'Other') === c).length;
    items.push([c, `${c} ${cnt}`]);
  }
  for (const [val, label] of items) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'cat-pill' + (activeCat === val ? ' active' : '');
    btn.textContent = label;
    btn.addEventListener('click', () => setCat(val));
    box.appendChild(btn);
  }
}

function setCat(cat) {
  activeCat = cat;
  renderCatPills();
  applyFilters();
}

async function fetchGotos() {
  try {
    const res = await fetch('/api/gotos');
    if (!res.ok) throw new Error(await res.text());
    allGotos = await res.json();
    renderCatPills();
    applyFilters();
  } catch (err) {
    document.getElementById('gotoCount').textContent = 'Error loading';
    document.getElementById('gotosBody').innerHTML = `<tr><td colspan="5" style="color:var(--rui-danger);text-align:center;padding:24px;">Failed to load gotos: ${esc(err.message)}</td></tr>`;
  }
}

function applyFilters() {
  const q = document.getElementById('searchInput').value.trim().toLowerCase();
  const filtered = allGotos.filter(g => {
    const catOk = activeCat === 'ALL' || (g.category || 'Other') === activeCat;
    if (!catOk) return false;
    if (!q) return true;
    return (
      g.keyword.toLowerCase().includes(q) ||
      (g.title || '').toLowerCase().includes(q) ||
      (g.description || '').toLowerCase().includes(q) ||
      (g.target_url || '').toLowerCase().includes(q) ||
      (g.category || '').toLowerCase().includes(q)
    );
  });
  document.getElementById('gotoCount').textContent = `Showing ${filtered.length} of ${allGotos.length} goto${allGotos.length === 1 ? '' : 's'}`;
  renderTable(filtered);
}

function renderTable(list) {
  const tbody = document.getElementById('gotosBody');
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--rui-text-muted);padding:28px;">No matching gotos found.</td></tr>';
    return;
  }
  tbody.innerHTML = list.map(g => {
    const kw = esc(g.keyword);
    const desc = g.description ? `<span class="svc-desc" title="${esc(g.description)}">${esc(g.description)}</span>` : '';
    const delBtn = g.is_system ? '' : `<button type="button" class="ico-btn del" title="Delete ${kw}/" aria-label="Delete ${kw}" onclick="deleteGoto('${kw}')">${ICON_DEL}</button>`;
    return `<tr>
      <td><a class="goto-chip" href="/resolve-goto?keyword=${encodeURIComponent(g.keyword)}" target="_blank" rel="noopener">${kw}/</a></td>
      <td class="svc-cell"><div class="svc-line"><span class="svc-title">${esc(g.title)}</span>${desc}</div></td>
      <td><a class="target-link" href="${esc(g.target_url)}" target="_blank" rel="noopener" title="${esc(g.target_url)}">${esc(g.target_url)}</a></td>
      <td><span class="cat-badge">${esc(g.category || 'Other')}</span></td>
      <td class="actions-cell"><div class="icon-actions">
        <button type="button" class="ico-btn" title="Copy http://${kw}" aria-label="Copy ${kw}" onclick="copyGoto('http://${kw}', this)">${ICON_COPY}</button>
        <a class="ico-btn" href="/resolve-goto?keyword=${encodeURIComponent(g.keyword)}" target="_blank" rel="noopener" title="Open ${kw}/" aria-label="Open ${kw}">${ICON_OPEN}</a>
        ${delBtn}
      </div></td>
    </tr>`;
  }).join('');
}

async function copyGoto(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      btn.innerHTML = ICON_CHECK;
      btn.classList.add('copied');
      setTimeout(() => { btn.innerHTML = ICON_COPY; btn.classList.remove('copied'); }, 1300);
    }
    showToast('Copied ' + text, 'ok');
  } catch (e) {
    showToast('Copy failed', 'err');
  }
}

function openModal() {
  document.getElementById('addModal').classList.add('active');
  setTimeout(() => document.getElementById('mKeyword').focus(), 40);
}
function closeModal() { document.getElementById('addModal').classList.remove('active'); }

async function saveGoto(e) {
  e.preventDefault();
  const payload = {
    keyword: document.getElementById('mKeyword').value.trim().toLowerCase(),
    target_url: document.getElementById('mTarget').value.trim(),
    title: document.getElementById('mTitle').value.trim(),
    description: document.getElementById('mDesc').value.trim(),
    category: document.getElementById('mCat').value,
  };
  try {
    const res = await fetch('/api/gotos', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    if (!res.ok) throw new Error(await res.text());
    closeModal();
    document.getElementById('gotoForm').reset();
    showToast('Saved goto "' + payload.keyword + '/"', 'ok');
    fetchGotos();
  } catch (err) {
    showToast('Error saving goto: ' + err.message, 'err');
  }
}

async function deleteGoto(kw) {
  if (!confirm(`Delete goto '${kw}/'?`)) return;
  try {
    const res = await fetch('/api/gotos/' + encodeURIComponent(kw), {method: 'DELETE'});
    if (!res.ok) throw new Error(await res.text());
    showToast('Deleted goto "' + kw + '/"', 'ok');
    fetchGotos();
  } catch (err) {
    showToast('Delete error: ' + err.message, 'err');
  }
}

async function testDns() {
  const host = document.getElementById('testHost').value.trim();
  const out = document.getElementById('testResult');
  if (!host) return;
  out.classList.add('show');
  out.textContent = 'Resolving via 172.30.0.4:53...';
  try {
    const res = await fetch('/api/dns/test?name=' + encodeURIComponent(host));
    const data = await res.json();
    const ipColor = data.ip ? 'var(--rui-success)' : 'var(--rui-danger)';
    out.innerHTML = `<span>Query: <strong>${esc(data.name)}</strong> &rarr; <strong style="color:${ipColor};">${esc(data.ip || 'NXDOMAIN')}</strong> <span style="color:var(--rui-text-muted);">(${esc(data.type)} · ${esc(data.time_ms)}ms)</span></span><button type="button" class="ico-btn" onclick="document.getElementById('testResult').classList.remove('show')" title="Dismiss" aria-label="Dismiss">&times;</button>`;
  } catch (err) {
    out.innerHTML = `<span style="color:var(--rui-danger);">Error: ${esc(err.message)}</span>`;
  }
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeModal();
  if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes((document.activeElement || {}).tagName)) {
    e.preventDefault();
    document.getElementById('searchInput').focus();
  }
});

fetchGotos();
</script>
</body>
</html>
"""


def check_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if origin and origin not in ("http://browser-gateway:8080", "http://goto:8080", "http://goto"):
        pass


# --------------------------------------------------------------------------- #
# app lifespan & routing
# --------------------------------------------------------------------------- #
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


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _http
    init_db()
    if not SHARE_SECRET:
        log.error("SHARE_SECRET is not set: MyApps secure mode and sharing will not work")
    sync_lldap_groups()
    _http = httpx.AsyncClient(verify=False, timeout=httpx.Timeout(10.0, connect=5.0))
    reaper_task = asyncio.create_task(reaper())
    asyncio.create_task(policy_warmup())
    reconcile_task = asyncio.create_task(reconcile_loop())

    dns_handler = DnsHandler()
    loop = asyncio.get_running_loop()
    dns_udp_transport, _ = await loop.create_datagram_endpoint(
        lambda: DnsUdpProtocol(dns_handler),
        local_addr=("0.0.0.0", 53),
    )
    dns_tcp_server = await start_dns_tcp(dns_handler, "0.0.0.0", 53)
    log.info("In-House DNS Server listening on 0.0.0.0:53 (UDP & TCP)")

    try:
        yield
    finally:
        reaper_task.cancel()
        dns_udp_transport.close()
        dns_tcp_server.close()
        await dns_tcp_server.wait_closed()
        if _http is not None:
            await _http.aclose()


# NOTE: docs_url/redoc_url are disabled on purpose. FastAPI registers its
# Swagger UI at /docs during init, and Starlette matches routes in order, so
# the built-in route shadows the Markdown docs browser defined near the bottom
# of this file. With them enabled, /docs opened Swagger UI and failed on
# /openapi.json ("Failed to load API definition"). The custom /docs handler
# must be the only route on that path.
app = FastAPI(
    title="browser-gateway",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)


@app.api_route("/health", methods=["GET", "HEAD"])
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





@app.api_route("/pac", methods=["GET", "HEAD"])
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


@app.api_route("/", methods=["GET", "HEAD"])
async def root_router(request: Request):
    host = (request.headers.get("host") or "").split(":")[0].strip().lower()
    if "internal" in host:
        return await portal(request)
    if "status" in host:
        return await status_page(request)
    return await gotos_page(request)


@app.api_route("/portal", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def portal(request: Request):
    user, _groups = await _identity(request)
    if not user:
        source = request.client.host if request.client else ""
        row = query("SELECT username FROM sessions WHERE ip = ?", (source,))
        user = row[0]["username"] if row else "guest"
    return HTMLResponse(PORTAL_HTML.replace("__USER__", html.escape(user)))



# --------------------------------------------------------------------------- #
# site access control: internal-only toggle (edits the nginx include)
# --------------------------------------------------------------------------- #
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


@app.get("/api/access")
async def api_access(request: Request):
    user, groups = await _identity(request)
    conf = await asyncio.to_thread(_read_nginx_conf)
    sites = await asyncio.to_thread(parse_access_sites, conf)
    return {"admin": _is_admin(user, groups), "user": user or "", "sites": sites}


@app.post("/api/access")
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


@app.post("/api/access/bulk")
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


@app.api_route("/status", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def status_page(request: Request):
    return HTMLResponse(STATUS_HTML)


@app.get("/api/status-data")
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
    assert _http is not None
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
            resp = await _http.get(check_url, headers=headers, timeout=2.5)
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


@app.api_route("/gotos", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def gotos_page(request: Request):
    source = request.client.host if request.client else ""
    row = query("SELECT username FROM sessions WHERE ip = ?", (source,))
    user = row[0]["username"] if row else "admin"
    return HTMLResponse(GOTOS_HTML.replace("__USER__", html.escape(user)))


# --------------------------------------------------------------------------- #
# gotos & resolution
# --------------------------------------------------------------------------- #
@app.api_route("/resolve-goto", methods=["GET", "HEAD"])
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


@app.get("/api/groups")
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


@app.get("/api/gotos")
async def api_get_gotos():
    rows = query("SELECT keyword, target_url, title, description, category, icon, is_system FROM gotos ORDER BY is_system DESC, keyword ASC")
    return [dict(r) for r in rows]


@app.post("/api/gotos")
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


@app.delete("/api/gotos/{keyword}")
async def api_delete_goto(keyword: str):
    kw = sanitize(keyword).lower()
    row = query("SELECT is_system FROM gotos WHERE keyword = ?", (kw,))
    if not row:
        raise HTTPException(status_code=404, detail="goto not found")
    if row[0]["is_system"] == 1:
        raise HTTPException(status_code=400, detail="cannot delete system gotos")

    execute("DELETE FROM gotos WHERE keyword = ?", (kw,))
    return {"ok": True, "deleted": kw}


@app.get("/api/dns/test")
async def api_dns_test(name: str):
    start = time.perf_counter()
    ip = resolve_internal_ip(name)
    elapsed = round((time.perf_counter() - start) * 1000, 2)
    return {"name": name, "ip": ip or "172.30.0.2", "type": "A", "time_ms": elapsed}


# --------------------------------------------------------------------------- #
# firewall & squid proxy management api
# --------------------------------------------------------------------------- #
@app.get("/api/firewall/status")
async def api_firewall_status():
    assert _http is not None
    try:
        r = await _http.get("http://172.30.0.5:3000/control/status", auth=(ADGUARD_USER, ADGUARD_PASS), timeout=2.0)
        status_data = r.json()
    except Exception as e:
        status_data = {"error": str(e), "running": False}

    try:
        r_stats = await _http.get("http://172.30.0.5:3000/control/stats", auth=(ADGUARD_USER, ADGUARD_PASS), timeout=2.0)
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


@app.get("/api/firewall/squid/blocked-domains")
async def api_squid_get_blocked():
    blocked_file = os.getenv("SQUID_BLOCKED_DOMAINS", "/squid_blocked_domains.txt")
    domains = []
    if os.path.exists(blocked_file):
        with open(blocked_file, "r") as f:
            domains = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    return {"ok": True, "domains": domains}


@app.post("/api/firewall/squid/blocked-domains")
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


@app.delete("/api/firewall/squid/blocked-domains")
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


# --------------------------------------------------------------------------- #
# user administration: offboarding (phase 1) + network policy
# --------------------------------------------------------------------------- #
def lldap_users() -> Optional[set]:
    try:
        conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True, timeout=5.0)
        try:
            return {row[0] for row in conn.execute("SELECT user_id FROM users")}
        finally:
            conn.close()
    except Exception:
        return None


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
    if _http is None:
        return "", ""
    host = request.headers.get("host") or "internal.rohan.run.place"
    forwarded = {
        "Cookie": request.headers.get("cookie", ""),
        "X-Original-URL": f"https://{host}/",
        "X-Original-Method": "GET",
        "X-Forwarded-Host": host,
    }
    try:
        resp = await _http.get(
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


@app.get("/admin/offboarding/api/filtering")
async def offboarding_filtering(request: Request):
    require_admin(request)
    return {"ok": True, "filtering": await asyncio.to_thread(adguard_filtering)}


@app.post("/admin/offboarding/api/filtering")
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


@app.get("/admin/offboarding", response_class=HTMLResponse)
async def offboarding_page(request: Request):
    try:
        require_admin(request)
    except HTTPException as exc:
        return HTMLResponse(
            f"<h1>{exc.status_code}</h1><p>{html.escape(str(exc.detail))}</p>",
            status_code=exc.status_code,
        )
    return HTMLResponse(OFFBOARDING_HTML)


@app.get("/admin/offboarding/api/avatar/{target_user}")
async def offboarding_user_avatar(target_user: str, request: Request):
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


@app.get("/admin/offboarding/api/state")
async def offboarding_state(request: Request):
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


@app.get("/admin/offboarding/api/manifest/{user}")
async def offboarding_manifest(user: str, request: Request):
    require_admin(request)
    target = sanitize(user)
    if not target:
        raise HTTPException(status_code=400, detail="bad username")
    return {"ok": True, "manifest": _manifest(target)}


@app.post("/admin/offboarding/api/user/{user}")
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


@app.post("/admin/offboarding/api/user/{user}/hold")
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


@app.post("/admin/offboarding/api/user/{user}/policy")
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


@app.get("/admin/offboarding/api/reconcile")
async def offboarding_reconcile(request: Request):
    require_admin(request)
    return {"ok": True, "reconcile": await asyncio.to_thread(reconcile_report)}


OFFBOARDING_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>User Administration · Rohan Run Place</title>
<link rel="icon" type="image/svg+xml" href="/portal/icons/firewall.svg">
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui.css?v=20261221_global">
  <script>(function(){try{var c=document.cookie,s=c.indexOf("rui_theme=dark")!==-1?"dark":c.indexOf("rui_theme=light")!==-1?"light":localStorage.getItem("rui-theme"),t=(s==="dark"||s==="light")?s:(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");document.documentElement.setAttribute("data-theme",t);}catch(e){}})();</script>
<script src="https://ui.rohan.run.place/run-ui.js?v=20261221_global" defer></script>
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui-loader.css?v=20261219">
<script src="https://ui.rohan.run.place/run-ui-loader.js?v=20261219" defer></script>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--rui-bg, #f8fafc); color: var(--rui-text, #0f172a); font-size: 13px; }
  .ua-wrap { width: 100%; max-width: none; margin: 18px 0 34px; padding: 0 24px; }
  .ua-kpis { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
  .ua-shell { display: grid; grid-template-columns: 225px minmax(0, 1fr); gap: 18px; align-items: start; }
  @media (max-width: 1120px) {
    .ua-kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .ua-shell { grid-template-columns: 1fr; }
  }
  @media (max-width: 680px) {
    .ua-wrap { padding: 0 12px; margin: 12px 0 24px; }
    .ua-kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    .hide-sm { display: none; }
  }
  .ua-nav-svc {
    display: inline-flex; align-items: center; justify-content: center;
    width: 34px; height: 34px; border-radius: 8px; transition: background .15s ease;
  }
  .ua-nav-svc:hover { background: rgba(255,255,255,0.18); }
  .ua-nav-svc img { width: 22px; height: 22px; object-fit: contain; border: none; }
  .ua-side-link {
    display: flex; align-items: center; gap: 9px; padding: 7px 10px; border-radius: 7px;
    color: var(--rui-text-secondary, #475569); text-decoration: none; font-size: 12.5px; font-weight: 500;
    border: none; background: transparent; width: 100%; text-align: left; cursor: pointer; font-family: inherit;
  }
  .ua-side-link:hover { background: #f1f5f9; color: #0f172a; }
  .ua-side-link.active { background: #eff6ff; color: #1d4ed8; font-weight: 600; }
  .ua-user-cell { display: flex; align-items: center; gap: 10px; min-width: 220px; }
  .ua-user-av { width: 34px; height: 34px; border-radius: 9999px; object-fit: cover; flex-shrink: 0; border: 1px solid #e2e8f0; background: #2563eb; }
  .ua-filterbar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    background: #fff; border: 1px solid var(--rui-border, #e2e8f0); border-radius: 10px;
    padding: 11px 15px; margin-bottom: 14px;
  }
  .ua-toolbar {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    padding: 11px 14px; border-bottom: 1px solid var(--rui-border, #e2e8f0); background: #fcfcfd;
  }
  .ua-num { width: 62px; height: 28px; padding: 0 6px; border: 1px solid var(--rui-border, #e2e8f0); border-radius: 6px; font-size: 12px; }
  .ua-reconcile-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; }
  .ua-modal-head {
    padding: 14px 18px; background: #f8fafc; border-bottom: 1px solid #e2e8f0;
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-shrink: 0;
  }
  .ua-modal-body { padding: 16px 18px; overflow: auto; flex: 1; }
  .ua-kv-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 10px; margin-bottom: 14px; }
  .ua-kv { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 9px 12px; }
  .ua-kv-k { font-size: 10.5px; color: #64748b; text-transform: uppercase; font-weight: 700; }
  .ua-kv-v { font-size: 12.5px; font-weight: 600; margin-top: 2px; word-break: break-all; }
</style>
</head>
<body>
  <header class="rui-navbar rui-navbar-brand">
    <a class="rui-brand" href="/admin/offboarding">
      <div class="rui-brand-logo" style="background:rgba(255,255,255,0.16);padding:4px">
        <img src="/portal/icons/lldap.svg" width="24" height="24" alt="" style="display:block">
      </div>
      <div>
        <h1 class="rui-brand-title">User Administration</h1>
        <p class="rui-brand-sub"><span class="rui-dot rui-dot-success"></span> <span id="hdrSub">LLDAP Directory, Workspaces &amp; Offboarding</span></p>
      </div>
    </a>
    <div class="rui-nav-actions">
      <button class="rui-icon-btn rui-icon-btn-nav" onclick="load()" title="Refresh State" aria-label="Refresh State">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
      </button>
      <a class="ua-nav-svc" href="https://user.rohan.run.place/" target="_blank" title="LLDAP Directory"><img src="/portal/icons/lldap.svg" alt="LLDAP"></a>
      <a class="ua-nav-svc" href="https://firewall.rohan.run.place/" target="_blank" title="Firewall &amp; AdGuard"><img src="/portal/icons/firewall.svg" alt="AdGuard"></a>
      <a class="ua-nav-svc" href="https://db.rohan.run.place/" target="_blank" title="Firm DB Explorer"><img src="/portal/icons/db.svg" alt="DB Explorer"></a>
      <a class="ua-nav-svc" href="https://auth.rohan.run.place/" target="_blank" title="SSO Portal"><img src="/portal/icons/myapps.svg" alt="Portal"></a>
      <a class="rui-user-badge" href="https://auth.rohan.run.place/whoami" data-rui-user-badge title="View Identity (WhoAmI)">
        <img class="rui-avatar-img" src="https://auth.rohan.run.place/whoami/avatar" alt="User">
        <div>
          <div class="rui-user-name">Loading...</div>
          <div class="rui-user-role">...</div>
        </div>
      </a>
    </div>
  </header>

  <main class="ua-wrap">
    <div id="err" class="rui-alert rui-alert-danger rui-mb-3" style="display:none"></div>

    <section class="ua-kpis" id="summary"></section>

    <div class="ua-filterbar">
      <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
        <label style="display:inline-flex;align-items:center;gap:8px;cursor:pointer;font-weight:600">
          <input type="checkbox" id="globalSafeSearch" onchange="setGlobalSafeSearch(this.checked)">
          Global Safe Search (All Users)
        </label>
        <span class="rui-text-muted" style="font-size:12px">Per-user <b>Safe Search Exempt</b> overrides this switch. Syncs automatically with AdGuard DNS &amp; Squid.</span>
      </div>
      <span class="rui-badge rui-badge-primary">Phase 1 · Reversible Disable + IP Quarantine (Data Retained)</span>
    </div>

    <div class="ua-shell">
      <aside class="rui-sidebar">
        <div class="rui-sidebar-title">Lifecycle Views</div>
        <button class="ua-side-link active" id="tabBtn-users" onclick="switchView('users')">All Firm Users</button>
        <button class="ua-side-link" id="tabBtn-reconcile" onclick="switchView('reconcile')">Reconcile Orphans</button>
        <button class="ua-side-link" id="tabBtn-audit" onclick="switchView('audit')">Lifecycle Audit Log</button>

        <div class="rui-sidebar-title" style="margin-top:14px">Quick Filter</div>
        <button class="ua-side-link" onclick="quickFilter('all','all')">All Accounts</button>
        <button class="ua-side-link" onclick="quickFilter('human','all')">Human Employees</button>
        <button class="ua-side-link" onclick="quickFilter('agent','all')">AI Agents &amp; Service</button>
        <button class="ua-side-link" onclick="quickFilter('all','disabled')">Disabled / Offboarded</button>
        <button class="ua-side-link" onclick="quickFilter('all','workspace')">With Browser Session</button>
      </aside>

      <div style="min-width:0">
        <section id="view-users" class="rui-card">
          <div class="ua-toolbar">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;flex:1">
              <div class="rui-search-box" style="max-width:320px;flex:1;min-width:200px">
                <input class="rui-input" id="userSearch" placeholder="Search name, username, email, role, IP..." oninput="page=1;renderUsers()">
              </div>
              <select class="rui-select" style="width:auto" id="kindFilter" onchange="page=1;renderUsers()">
                <option value="all">All Account Types</option>
                <option value="human">Humans Only</option>
                <option value="agent">AI Agents Only</option>
                <option value="service">Service Accounts</option>
              </select>
              <select class="rui-select" style="width:auto" id="stateFilter" onchange="page=1;renderUsers()">
                <option value="all">All States</option>
                <option value="active">Active</option>
                <option value="disabled">Disabled</option>
                <option value="workspace">With Workspace IP</option>
              </select>
            </div>
            <select class="rui-select" style="width:auto" id="pageSize" onchange="page=1;renderUsers()">
              <option value="15">15 / page</option>
              <option value="25" selected>25 / page</option>
              <option value="50">50 / page</option>
            </select>
          </div>

          <div class="rui-table-wrap">
            <table class="rui-table">
              <thead>
                <tr>
                  <th>User</th>
                  <th class="hide-sm">Type &amp; LLDAP</th>
                  <th>State</th>
                  <th class="hide-sm">Workspace / IP</th>
                  <th class="hide-sm">Adult Exempt</th>
                  <th class="hide-sm">Safe Search Exempt</th>
                  <th class="hide-sm">Retention &amp; Hold</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody id="users">
                <tr aria-hidden="true"><td><div class="rui-skel" style="width:140px"></div></td><td><div class="rui-skel" style="width:90px"></div></td><td><div class="rui-skel" style="width:70px"></div></td><td><div class="rui-skel" style="width:60px"></div></td><td><div class="rui-skel" style="width:110px"></div></td><td><div class="rui-skel" style="width:120px"></div></td></tr>
                <tr aria-hidden="true"><td><div class="rui-skel" style="width:120px"></div></td><td><div class="rui-skel" style="width:80px"></div></td><td><div class="rui-skel" style="width:70px"></div></td><td><div class="rui-skel" style="width:60px"></div></td><td><div class="rui-skel" style="width:100px"></div></td><td><div class="rui-skel" style="width:120px"></div></td></tr>
              </tbody>
            </table>
          </div>
          <div class="rui-pagination" id="usersPager" style="padding:10px 14px"></div>
        </section>

        <section id="view-reconcile" style="display:none">
          <div class="rui-card">
            <div class="rui-card-header">
              <div>
                <h2 class="rui-card-title">Orphaned Infrastructure Artifacts</h2>
                <p class="rui-card-subtitle">Sessions, containers, volumes, profiles, or ACLs without a matching LLDAP user. Nothing is deleted automatically.</p>
              </div>
            </div>
            <div class="ua-reconcile-grid" id="reconcile"></div>
          </div>
        </section>

        <section id="view-audit" class="rui-card" style="display:none">
          <div class="rui-card-header">
            <div>
              <h2 class="rui-card-title">Lifecycle &amp; Offboarding Audit Trail</h2>
              <p class="rui-card-subtitle">Immutable record of disable/enable operations, legal holds, and filtering policy changes.</p>
            </div>
          </div>
          <div class="rui-table-wrap">
            <table class="rui-table">
              <thead><tr><th>When</th><th>Actor</th><th>Target</th><th>Action</th><th>Detail</th></tr></thead>
              <tbody id="audit">
                <tr aria-hidden="true"><td><div class="rui-skel" style="width:160px"></div></td><td><div class="rui-skel" style="width:90px"></div></td><td><div class="rui-skel" style="width:110px"></div></td><td><div class="rui-skel rui-skel-pill" style="height:20px;width:90px"></div></td><td><div class="rui-skel" style="width:220px"></div></td></tr>
                <tr aria-hidden="true"><td><div class="rui-skel" style="width:150px"></div></td><td><div class="rui-skel" style="width:80px"></div></td><td><div class="rui-skel" style="width:100px"></div></td><td><div class="rui-skel rui-skel-pill" style="height:20px;width:90px"></div></td><td><div class="rui-skel" style="width:200px"></div></td></tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  </main>

  <!-- Big Manifest Modal -->
  <div class="rui-modal-backdrop" id="manifestBackdrop" onclick="if(event.target===this) RunUI.closeModal('#manifestBackdrop')">
    <div class="rui-modal rui-modal-xl" role="dialog" aria-modal="true">
      <div class="ua-modal-head">
        <div>
          <h3 class="rui-card-title" id="mTitle">User Lifecycle Manifest</h3>
          <p class="rui-card-subtitle" id="mSub"></p>
        </div>
        <button class="rui-icon-btn" onclick="RunUI.closeModal('#manifestBackdrop')" title="Close" aria-label="Close">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <div class="ua-modal-body" id="mBody"></div>
    </div>
  </div>

<script>
const API = '/admin/offboarding/api';
const esc = (v) => String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const when = (ts) => ts ? new Date(ts * 1000).toLocaleString() : '—';
let DATA = null;
let page = 1;

function showErr(msg) {
  const el = document.getElementById('err');
  el.textContent = msg || '';
  el.style.display = msg ? 'block' : 'none';
}

async function api(path, options) {
  const response = await fetch(API + path, Object.assign({ credentials: 'same-origin', headers: { 'Content-Type': 'application/json' } }, options || {}));
  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch (e) { data = { detail: text }; }
  if (!response.ok) throw new Error(data.detail || ('HTTP ' + response.status));
  return data;
}

async function load() {
  showErr('');
  DATA = await api('/state');
  render();
}

function switchView(v) {
  ['users', 'reconcile', 'audit'].forEach(k => {
    document.getElementById('view-' + k).style.display = (k === v) ? 'block' : 'none';
    const b = document.getElementById('tabBtn-' + k);
    if (b) b.classList.toggle('active', k === v);
  });
}

function quickFilter(kind, st) {
  switchView('users');
  document.getElementById('kindFilter').value = kind;
  document.getElementById('stateFilter').value = st;
  page = 1;
  renderUsers();
}

function render() {
  const users = DATA.users || [];
  const reconcile = DATA.reconcile || {};
  const counts = {
    total: users.length,
    active: users.filter((u) => u.state !== 'disabled').length,
    disabled: users.filter((u) => u.state === 'disabled').length,
    workspaces: users.filter((u) => u.has_session).length,
    orphans: Object.values(reconcile.orphans || {}).reduce((n, list) => n + list.length, 0)
  };
  document.getElementById('hdrSub').textContent = `${counts.total} LLDAP & workspace accounts · ${counts.workspaces} active sessions`;
  document.getElementById('summary').innerHTML = [
    ['Total Users', counts.total, 'LLDAP + Workspaces'],
    ['Active', counts.active, 'Permitted SSO'],
    ['Disabled', counts.disabled, 'Revoked / Quarantined'],
    ['Workspaces', counts.workspaces, 'Active Browser Sessions'],
    ['Orphans', counts.orphans, 'Unlinked Artifacts']
  ].map(([label, value, meta]) => `<div class="rui-kpi-card"><div class="rui-kpi-label">${label}</div><div class="rui-kpi-value">${value}</div><div class="rui-kpi-meta">${meta}</div></div>`).join('');

  const globalSafe = (DATA.filtering && DATA.filtering.safe_search) || {};
  const globalBox = document.getElementById('globalSafeSearch');
  if (globalBox) globalBox.checked = !!globalSafe.enabled;

  renderUsers();

  const orphans = reconcile.orphans || {};
  document.getElementById('reconcile').innerHTML = Object.keys(orphans).map((key) =>
    `<div class="rui-card" style="padding:12px;margin:0"><div class="rui-user-name">${esc(key)} (${orphans[key].length})</div>` +
    (orphans[key].length ? orphans[key].map((x) => `<div class="rui-mono" style="margin-top:4px">${esc(x)}</div>`).join('') : '<div class="rui-text-muted" style="margin-top:4px">none</div>') +
    '</div>'
  ).join('') +
  `<div class="rui-card" style="padding:12px;margin:0"><div class="rui-user-name">Without Browser Session (${(reconcile.without_session || []).length})</div>` +
  ((reconcile.without_session || []).length ? reconcile.without_session.map((x) => `<span class="rui-badge rui-badge-neutral" style="margin:3px 3px 0 0">${esc(x)}</span>`).join('') : '<div class="rui-text-muted">none</div>') + '</div>';

  document.getElementById('audit').innerHTML = (DATA.audit || []).slice(0, 60).map((a) =>
    `<tr><td class="rui-mono" style="white-space:nowrap">${esc(when(a.ts))}</td><td><b>${esc(a.actor)}</b></td><td><code>${esc(a.target)}</code></td><td><span class="rui-badge rui-badge-primary">${esc(a.action)}</span></td><td class="rui-text-muted">${esc((a.detail || '').slice(0, 220))}</td></tr>`
  ).join('') || '<tr><td colspan="5" class="rui-text-muted">No entries yet.</td></tr>';
}

function renderUsers() {
  const q = (document.getElementById('userSearch')?.value || '').trim().toLowerCase();
  const kf = document.getElementById('kindFilter')?.value || 'all';
  const sf = document.getElementById('stateFilter')?.value || 'all';
  const ps = Number(document.getElementById('pageSize')?.value || 25);

  const filtered = (DATA.users || []).filter((u) => {
    if (kf !== 'all' && u.kind !== kf) return false;
    if (sf === 'active' && u.state === 'disabled') return false;
    if (sf === 'disabled' && u.state !== 'disabled') return false;
    if (sf === 'workspace' && !u.has_session) return false;
    if (q) {
      const hay = `${u.username} ${u.full_name} ${u.email} ${u.role} ${u.ip} ${(u.groups||[]).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const meta = RunUI.paginate(filtered, page, ps);
  page = meta.page;

  document.getElementById('users').innerHTML = meta.items.map((u) => {
    const disabled = u.state === 'disabled';
    const cBadge = u.container === 'running' ? 'rui-badge-success' : 'rui-badge-neutral';
    const kindBadge = u.kind === 'agent' ? 'rui-badge-primary' : (u.kind === 'service' ? 'rui-badge-warning' : 'rui-badge-neutral');
    return `<tr>
      <td>
        <div class="ua-user-cell">
          <img class="ua-user-av" src="${esc(u.avatar_url)}" alt="${esc(u.username)}">
          <div style="min-width:0">
            <div style="font-weight:700">${esc(u.full_name || u.username)} <span class="rui-text-muted rui-mono" style="font-weight:400">@${esc(u.username)}</span></div>
            <div style="font-size:11.5px;color:#64748b">${esc(u.role || '—')} ${u.email ? '· ' + esc(u.email) : ''}</div>
          </div>
        </div>
      </td>
      <td class="hide-sm">
        <span class="rui-badge ${kindBadge}">${esc(u.kind)}</span>
        ${u.in_lldap ? '<span class="rui-badge rui-badge-success">LLDAP</span>' : '<span class="rui-badge rui-badge-danger">orphan</span>'}
      </td>
      <td>
        <span class="rui-badge ${disabled ? 'rui-badge-danger' : 'rui-badge-success'}">${esc(u.state)}</span>
        ${u.legal_hold ? '<div style="margin-top:3px"><span class="rui-badge rui-badge-warning">legal hold</span></div>' : ''}
      </td>
      <td class="hide-sm">
        ${u.has_session ? `<code>${esc(u.ip)}</code>` : '<span class="rui-text-muted">No session</span>'}
        <div style="margin-top:3px"><span class="rui-badge ${cBadge}">${esc(u.container)}</span></div>
      </td>
      <td class="hide-sm"><input type="checkbox" ${u.adult_exempt ? 'checked' : ''} onchange="setPolicy('${esc(u.username)}', this.checked, ${u.safe_search_exempt ? 'true' : 'false'})"></td>
      <td class="hide-sm"><input type="checkbox" ${u.safe_search_exempt ? 'checked' : ''} onchange="setPolicy('${esc(u.username)}', ${u.adult_exempt ? 'true' : 'false'}, this.checked)"></td>
      <td class="hide-sm">
        <div style="display:flex;align-items:center;gap:6px">
          <input class="ua-num" type="number" min="0" value="${esc(u.retention_days)}" onchange="setHold('${esc(u.username)}', this.value, ${u.legal_hold ? 'true' : 'false'})">
          <label style="font-size:11.5px;color:#64748b;display:inline-flex;align-items:center;gap:4px"><input type="checkbox" ${u.legal_hold ? 'checked' : ''} onchange="setHold('${esc(u.username)}', ${u.retention_days}, this.checked)"> hold</label>
        </div>
      </td>
      <td>
        <div class="rui-icon-actions">
          <button class="rui-icon-btn" title="Inspect Manifest" aria-label="Manifest" onclick="manifest('${esc(u.username)}')">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/></svg>
          </button>
          ${disabled
            ? `<button class="rui-btn rui-btn-success rui-btn-sm" onclick="act('${esc(u.username)}','enable')">Enable</button>`
            : `<button class="rui-btn rui-btn-danger rui-btn-sm" onclick="act('${esc(u.username)}','disable')">Disable</button>`}
        </div>
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="8" class="rui-text-muted" style="text-align:center;padding:24px">No users match current filter.</td></tr>';

  RunUI.renderPagination('#usersPager', meta, (np) => { page = np; renderUsers(); });
}

async function act(user, mode) {
  const reason = prompt((mode === 'disable' ? 'Disable ' : 'Enable ') + user + ' — reason (recorded in the audit log):', '');
  if (reason === null) return;
  if (!confirm(mode.toUpperCase() + ' ' + user + '? This is reversible for disable; data is retained.')) return;
  try { await api('/user/' + encodeURIComponent(user), { method: 'POST', body: JSON.stringify({ mode: mode, reason: reason }) }); RunUI.toast('Updated ' + user); await load(); }
  catch (e) { showErr(e.message); }
}

async function setGlobalSafeSearch(enabled) {
  try { await api('/filtering', { method: 'POST', body: JSON.stringify({ safe_search: enabled }) }); RunUI.toast('Global Safe Search updated'); await load(); }
  catch (e) { showErr(e.message); }
}

async function setPolicy(user, adult, safe) {
  try { await api('/user/' + encodeURIComponent(user) + '/policy', { method: 'POST', body: JSON.stringify({ adult_exempt: adult, safe_search_exempt: safe }) }); RunUI.toast('Policy saved for ' + user); await load(); }
  catch (e) { showErr(e.message); }
}

async function setHold(user, days, legal) {
  try { await api('/user/' + encodeURIComponent(user) + '/hold', { method: 'POST', body: JSON.stringify({ retention_days: Number(days), legal_hold: legal }) }); RunUI.toast('Retention updated for ' + user); await load(); }
  catch (e) { showErr(e.message); }
}

async function manifest(user) {
  try {
    const data = await api('/manifest/' + encodeURIComponent(user));
    const m = data.manifest || {};
    const ll = m.lldap || {};
    document.getElementById('mTitle').textContent = `${ll.display_name || user} (@${user})`;
    document.getElementById('mSub').textContent = `${ll.role || 'Account'} · State: ${m.state}`;
    document.getElementById('mBody').innerHTML = `
      <div class="ua-kv-grid">
        <div class="ua-kv"><div class="ua-kv-k">Account State</div><div class="ua-kv-v">${esc(m.state)} (retention ${m.retention_days}d · hold=${m.legal_hold})</div></div>
        <div class="ua-kv"><div class="ua-kv-k">LLDAP Email</div><div class="ua-kv-v">${esc(ll.email || '—')}</div></div>
        <div class="ua-kv"><div class="ua-kv-k">LLDAP Role</div><div class="ua-kv-v">${esc(ll.role || '—')}</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Container</div><div class="ua-kv-v">${esc((m.container||{}).name)} (${esc((m.container||{}).state)})</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Volume</div><div class="ua-kv-v">${esc((m.volume||{}).name)} (exists=${(m.volume||{}).exists})</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Session IP</div><div class="ua-kv-v">${esc((m.session||{}).ip || 'none')}</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Profile Dir</div><div class="ua-kv-v">${esc((m.profile||{}).path)} (${(m.profile||{}).exists})</div></div>
        <div class="ua-kv"><div class="ua-kv-k">Squid ACL</div><div class="ua-kv-v">${esc((m.squid_acl||{}).path)} (${(m.squid_acl||{}).exists})</div></div>
      </div>
      <div style="margin-bottom:12px">
        <div class="ua-kv-k" style="margin-bottom:4px">LLDAP Groups (${(ll.groups||[]).length})</div>
        <div>${(ll.groups||[]).map(g=>`<span class="rui-badge rui-badge-primary" style="margin:2px">${esc(g)}</span>`).join('') || '<span class="rui-text-muted">None</span>'}</div>
      </div>
      <div class="ua-kv-k" style="margin-bottom:4px">Raw Manifest JSON</div>
      <pre style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px;font-size:12px;overflow:auto">${esc(JSON.stringify(m, null, 2))}</pre>
    `;
    RunUI.openModal('#manifestBackdrop');
  } catch (e) { showErr(e.message); }
}

window.addEventListener('keydown', e => { if (e.key === 'Escape') RunUI.closeModal('#manifestBackdrop'); });
window.addEventListener('DOMContentLoaded', () => load().catch((e) => showErr(e.message)));
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# seamless sso internal auth handler for nginx
# --------------------------------------------------------------------------- #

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


@app.api_route("/internal/authz", methods=["GET", "HEAD", "POST"])
async def internal_authz(request: Request):
    assert _http is not None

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
        authelia_resp = await _http.get(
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



# --------------------------------------------------------------------------- #
# opencode web host: authenticate, then start/keep the shared workspace awake
# --------------------------------------------------------------------------- #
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


@app.api_route("/internal/opencode-authz", methods=["GET", "HEAD", "POST"])
async def opencode_authz(request: Request):
    """Nginx auth subrequest for opencode.rohan.run.place.

    Auto-authorizes active Selkies workspace sessions by IP (keeping auth valid
    inside the workspace even if the Authelia 2FA cookie expired), and otherwise
    authenticates through Authelia. Keeps the shared workspace awake.
    """
    assert _http is not None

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
        resp = await _http.get(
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


@app.get("/owner/connect")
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


@app.api_route("/share/ping", methods=["GET", "HEAD"])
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


@app.api_route("/share/authorize", methods=["GET", "HEAD"])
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


@app.api_route(
    "/authorize",
    methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
)
async def authorize(request: Request):
    assert _http is not None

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
            response = await _http.get(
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


@app.get("/api/status")
async def status():
    rows = query("SELECT username, ip, container, created_at, last_seen FROM sessions")
    return {
        "max_sessions": MAX_SESSIONS,
        "allowed_groups": sorted(ALLOWED_GROUPS),
        "sessions": [dict(row) for row in rows],
    }


# --------------------------------------------------------------------------- #
# per-user workspace controls (pause / stop / restart from the auth portal)
# --------------------------------------------------------------------------- #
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


@app.get("/api/workspace/share")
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


@app.post("/api/workspace/share")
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


@app.delete("/api/workspace/share/{share_id}")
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


@app.get("/api/workspace")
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


@app.post("/api/workspace/{action}")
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


@app.post("/api/provision/{username}")
async def provision(username: str, request: Request):
    if not ADMIN_TOKEN or request.headers.get("x-admin-token") != ADMIN_TOKEN:
        raise HTTPException(status_code=403, detail="forbidden")
    user = sanitize(username)
    if not user:
        raise HTTPException(status_code=400, detail="bad username")
    try:
        upstream = await ensure_session(user)
    except CapacityError as exc:
        raise HTTPException(status_code=429, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    return {"user": user, "upstream": upstream}


@app.get("/api/sandboxes")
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


DOCS_ROOT = os.path.realpath(os.getenv("DOCS_ROOT", "/docs"))


def _safe_doc_path(rel_path: str) -> str:
    rel = (rel_path or "").strip().lstrip("/")
    target = os.path.realpath(os.path.join(DOCS_ROOT, rel))
    if target != DOCS_ROOT and not target.startswith(DOCS_ROOT + os.sep):
        raise HTTPException(status_code=400, detail="Invalid documentation path")
    if "/.git" in target or os.path.basename(target) == ".git":
        raise HTTPException(status_code=403, detail="Access denied")
    return target


@app.get("/api/docs")
async def list_docs(path: str = ""):
    target = _safe_doc_path(path)
    if not os.path.exists(target):
        raise HTTPException(status_code=404, detail="Path not found")
    if os.path.isfile(target):
        rel = os.path.relpath(target, DOCS_ROOT)
        return {
            "type": "file",
            "path": rel,
            "size": os.path.getsize(target),
            "read_url": f"/api/docs/read?path={urllib.parse.quote(rel)}",
        }
    entries = []
    for name in sorted(os.listdir(target)):
        if name.startswith("."):
            continue
        full = os.path.join(target, name)
        rel = os.path.relpath(full, DOCS_ROOT)
        if os.path.isdir(full):
            entries.append({
                "name": name,
                "type": "dir",
                "path": rel,
                "list_url": f"/api/docs?path={urllib.parse.quote(rel)}",
            })
        elif os.path.isfile(full):
            entries.append({
                "name": name,
                "type": "file",
                "path": rel,
                "size": os.path.getsize(full),
                "read_url": f"/api/docs/read?path={urllib.parse.quote(rel)}",
            })
    rel_cur = "" if target == DOCS_ROOT else os.path.relpath(target, DOCS_ROOT)
    return {"type": "dir", "path": rel_cur, "entries": entries}


@app.get("/api/docs/tree")
async def docs_tree():
    if not os.path.isdir(DOCS_ROOT):
        raise HTTPException(status_code=404, detail="Docs root not mounted")
    files = []
    for root, dirs, names in os.walk(DOCS_ROOT):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(names):
            if name.startswith("."):
                continue
            full = os.path.join(root, name)
            rel = os.path.relpath(full, DOCS_ROOT)
            files.append({
                "path": rel,
                "size": os.path.getsize(full),
                "read_url": f"/api/docs/read?path={urllib.parse.quote(rel)}",
            })
    return {"root": "/", "count": len(files), "files": files}


@app.get("/api/docs/read")
async def read_doc(path: str, format: str = "raw"):
    target = _safe_doc_path(path)
    if not os.path.isfile(target):
        raise HTTPException(status_code=404, detail="File not found")
    size = os.path.getsize(target)
    if size > 2 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large (>2 MiB)")
    content = open(target, "r", encoding="utf-8", errors="replace").read()
    rel = os.path.relpath(target, DOCS_ROOT)
    if format == "json":
        return {"path": rel, "size": size, "content": content}
    return PlainTextResponse(content, media_type="text/markdown; charset=utf-8")


@app.get("/api/docs/search")
async def search_docs(q: str):
    term = (q or "").strip().lower()
    if len(term) < 2:
        raise HTTPException(status_code=400, detail="Query must be at least 2 characters")
    results = [
        {
            "path": item["path"],
            "read_url": f"/api/docs/read?path={urllib.parse.quote(item['path'])}",
            "matches": item["matches"],
        }
        for item in _search_docs(term)
    ]
    return {"query": q, "count": len(results), "results": results}



WEB_SEARCH_GATEWAY_URL = os.getenv("WEB_SEARCH_GATEWAY_URL", "http://100.100.224.19:4000/v1/tools")


def _search_caller_name(request: Request) -> str:
    u = (request.headers.get("remote-user") or "").strip()
    if u:
        return u
    fwd = (request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if fwd:
        return fwd
    return request.client.host if request.client else "internal"


@app.get("/api/search")
async def internal_web_search_get(
    request: Request,
    q: str = "",
    query: str = "",
    count: int = 10,
    need_content: bool = False,
    ori_question: str = "",
):
    text = (q or query or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Missing query parameter 'q'")
    payload: Dict[str, Any] = {
        "query": text[:128],
        "count": max(1, min(50, int(count))),
        "need_content": bool(need_content),
    }
    if ori_question:
        payload["ori_question"] = ori_question[:128]
    try:
        resp = await _http.post(
            f"{WEB_SEARCH_GATEWAY_URL}/search",
            json=payload,
            headers={"X-Caller-Name": _search_caller_name(request)},
            timeout=30.0,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI Gateway search unreachable: {exc}")
    if resp.status_code != 200:
        raise HTTPException(status_code=resp.status_code, detail=resp.text[:400])
    return resp.json()


@app.post("/api/search")
async def internal_web_search_post(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    text = str(body.get("query") or body.get("q") or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Missing 'query' field")
    payload: Dict[str, Any] = {
        "query": text[:128],
        "count": max(1, min(50, int(body.get("count") or 10))),
        "need_content": bool(body.get("need_content", False)),
    }
    if body.get("ori_question"):
        payload["ori_question"] = str(body["ori_question"])[:128]
    if body.get("localization"):
        payload["localization"] = str(body["localization"])[:64]
    try:
        resp = await _http.post(
            f"{WEB_SEARCH_GATEWAY_URL}/search",
            json=payload,
            headers={"X-Caller-Name": _search_caller_name(request)},
            timeout=30.0,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI Gateway search unreachable: {exc}")
    if resp.status_code != 200:
        raise HTTPException(status_code=resp.status_code, detail=resp.text[:400])
    return resp.json()


@app.get("/api/fetch")
async def internal_web_fetch_get(request: Request, url: str = ""):
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Valid http/https 'url' required")
    try:
        resp = await _http.post(
            f"{WEB_SEARCH_GATEWAY_URL}/fetch",
            json={"url": u[:8192]},
            headers={"X-Caller-Name": _search_caller_name(request)},
            timeout=30.0,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI Gateway fetch unreachable: {exc}")
    if resp.status_code != 200:
        raise HTTPException(status_code=resp.status_code, detail=resp.text[:400])
    return resp.json()


@app.post("/api/fetch")
async def internal_web_fetch_post(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    u = str(body.get("url") or "").strip()
    if not u.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Valid http/https 'url' required")
    try:
        resp = await _http.post(
            f"{WEB_SEARCH_GATEWAY_URL}/fetch",
            json={"url": u[:8192]},
            headers={"X-Caller-Name": _search_caller_name(request)},
            timeout=30.0,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI Gateway fetch unreachable: {exc}")
    if resp.status_code != 200:
        raise HTTPException(status_code=resp.status_code, detail=resp.text[:400])
    return resp.json()


def _fmt_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def _resolve_doc_href(href: str, current_rel: str = "") -> str:
    """Resolve relative Memory doc links into clickable /docs?path=... URLs."""
    if href.startswith(("http://", "https://", "/", "#", "mailto:")):
        return href
    if href.startswith("file:///home/ubuntu/Memory/"):
        href = href[len("file:///home/ubuntu/Memory/"):]
        base_dir = ""
    else:
        base_dir = os.path.dirname((current_rel or "").strip("/"))
    path_part, _, frag = href.partition("#")
    if not path_part:
        return f"#{frag}" if frag else "#"
    import posixpath
    joined = posixpath.join(base_dir.replace(os.sep, "/"), path_part) if base_dir else path_part
    norm = posixpath.normpath(joined).lstrip("/")
    if norm == "." or norm.startswith(".."):
        return ""
    out = "/docs?path=" + urllib.parse.quote(norm)
    if frag:
        out += "#" + urllib.parse.quote(frag, safe="-_")
    return out


def _md_inline(text: str, current_rel: str = "") -> str:
    """Minimal, escape-first Markdown inline renderer (code, bold, italic, links)."""
    s = html.escape(text, quote=False)
    codes: list[str] = []

    def _stash(m):
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"

    s = re.sub(r"`([^`]+)`", _stash, s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\*\w])\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", s)

    def _link(m):
        raw_href = html.unescape(m.group(2))
        resolved = _resolve_doc_href(raw_href, current_rel)
        if resolved:
            return f'<a href="{html.escape(resolved, quote=True)}">{m.group(1)}</a>'
        return m.group(0)

    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", _link, s)
    return re.sub(r"\x00(\d+)\x00", lambda m: "<code>" + codes[int(m.group(1))] + "</code>", s)


def _render_markdown(text: str, current_rel: str = "") -> str:
    """Small dependency-free Markdown renderer for the internal docs UI."""
    lines = text.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    para: list[str] = []
    in_ul = in_ol = False
    i, n = 0, len(lines)

    def close_lists():
        nonlocal in_ul, in_ol
        if in_ul:
            out.append("</ul>")
            in_ul = False
        if in_ol:
            out.append("</ol>")
            in_ol = False

    def flush_para():
        if para:
            out.append("<p>" + _md_inline(" ".join(para), current_rel) + "</p>")
            para.clear()

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith("```"):
            flush_para()
            close_lists()
            lang = stripped.strip("`").strip()
            i += 1
            buf = []
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            cls = f' class="language-{html.escape(lang, quote=True)}"' if lang else ""
            out.append(f"<pre><code{cls}>" + html.escape("\n".join(buf)) + "</code></pre>")
            continue

        if not stripped:
            flush_para()
            close_lists()
            i += 1
            continue

        # Markdown table (header + separator + rows)
        if stripped.startswith("|") and i + 1 < n and re.match(
            r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$", lines[i + 1]
        ):
            flush_para()
            close_lists()
            header = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            out.append('<div class="rui-table-wrap"><table class="rui-table"><thead><tr>')
            out.extend(f"<th>{_md_inline(h, current_rel)}</th>" for h in header)
            out.append("</tr></thead><tbody>")
            for row in rows:
                out.append("<tr>" + "".join(f"<td>{_md_inline(c, current_rel)}</td>" for c in row) + "</tr>")
            out.append("</tbody></table></div>")
            continue

        m = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if m:
            flush_para()
            close_lists()
            lvl = len(m.group(1))
            raw_h = m.group(2).strip()
            slug = re.sub(r"[^a-z0-9]+", "-", raw_h.lower()).strip("-") or f"sec-{i}"
            out.append(f'<h{lvl} id="{html.escape(slug, quote=True)}">{_md_inline(raw_h, current_rel)}</h{lvl}>')
            i += 1
            continue

        if re.match(r"^\s*([-*_])\1{2,}\s*$", line):
            flush_para()
            close_lists()
            out.append("<hr>")
            i += 1
            continue

        if stripped.startswith(">"):
            flush_para()
            close_lists()
            buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip().lstrip(">").strip())
                i += 1
            out.append("<blockquote><p>" + _md_inline(" ".join(buf), current_rel) + "</p></blockquote>")
            continue

        m = re.match(r"^\s*[-*+]\s+(.*)$", line)
        if m:
            flush_para()
            if in_ol:
                out.append("</ol>")
                in_ol = False
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            out.append("<li>" + _md_inline(m.group(1), current_rel) + "</li>")
            i += 1
            continue

        m = re.match(r"^\s*\d+\.\s+(.*)$", line)
        if m:
            flush_para()
            if in_ul:
                out.append("</ul>")
                in_ul = False
            if not in_ol:
                out.append("<ol>")
                in_ol = True
            out.append("<li>" + _md_inline(m.group(1), current_rel) + "</li>")
            i += 1
            continue

        para.append(stripped)
        i += 1

    flush_para()
    close_lists()
    return "\n".join(out)


def _docs_sidebar_tree(current_rel: str) -> str:
    """Build dynamic grouped left-navigation sidebar from DOCS_ROOT."""
    cur_norm = (current_rel or "").strip("/")
    pinned = [
        ("RunUI Framework Guide", "ui-guide"),
        ("Agent & Docs Index", ""),
        ("Docs Overview", "README.md"),
        ("Agent Instructions", "7-ai-agents/agent-instructions.md"),
        ("Incidents Index", "incidents.md"),
        ("Web Search & Fetch API", "7-ai-agents/web-search-and-fetch-api.md"),
    ]
    sections: list[tuple[str, list[tuple[str, str]]]] = [("Quick Start", pinned)]
    try:
        top_entries = sorted(e for e in os.listdir(DOCS_ROOT) if not e.startswith("."))
    except Exception:
        top_entries = []

    root_files: list[tuple[str, str]] = []
    for name in top_entries:
        full = os.path.join(DOCS_ROOT, name)
        if os.path.isdir(full):
            items: list[tuple[str, str]] = []
            try:
                children = sorted(c for c in os.listdir(full) if not c.startswith("."))
            except Exception:
                children = []
            for ch in children:
                ch_full = os.path.join(full, ch)
                rel = os.path.relpath(ch_full, DOCS_ROOT)
                if os.path.isfile(ch_full) and ch.endswith((".md", ".txt", ".yml", ".yaml", ".json", ".sh", ".py")):
                    label = ch[:-3] if ch.endswith(".md") else ch
                    items.append((label.replace("-", " ").replace("_", " ").title(), rel))
                elif os.path.isdir(ch_full):
                    items.append((ch + "/", rel))
            if items:
                title = re.sub(r"^\d+[-_]", "", name).replace("-", " ").replace("_", " ").title()
                sections.append((title or name, items[:40]))
        elif os.path.isfile(full) and name not in ("AGENTS.md", "incidents.md") and name.endswith((".md", ".txt", ".yml", ".yaml", ".json", ".sh", ".py")):
            label = name[:-3] if name.endswith(".md") else name
            root_files.append((label.replace("-", " ").replace("_", " "), name))
    if root_files:
        sections.append(("Core References", root_files))

    html_parts: list[str] = []
    for sec_title, links in sections:
        html_parts.append(f'<div class="docs-nav-group"><div class="docs-nav-title">{html.escape(sec_title)}</div>')
        for label, rel in links:
            rel_clean = (rel or "").strip("/")
            active = " active" if rel_clean == cur_norm else ""
            href = "/docs" + (f"?path={urllib.parse.quote(rel_clean)}" if rel_clean else "")
            html_parts.append(f'<a class="docs-nav-item{active}" href="{href}" title="{html.escape(rel_clean or "/")}">{html.escape(label)}</a>')
        html_parts.append("</div>")
    return "".join(html_parts)


_DOCS_EXTRA_CSS = """<style>
  :root { --docs-nav-w: 272px; --docs-toc-w: 232px; }
  body { background: #ffffff; color: var(--rui-text, #0f172a); margin: 0; }
  .docs-navbar {
    position: sticky; top: 0; z-index: 60;
    background: rgba(255,255,255,.96); backdrop-filter: blur(8px);
    border-bottom: 1px solid var(--rui-border, #e2e8f0);
    padding: 0 clamp(14px, 2vw, 28px);
  }
  .docs-nav-row {
    max-width: 1680px; margin: 0 auto; min-height: 58px;
    display: flex; align-items: center; justify-content: space-between; gap: 14px;
  }
  .docs-nav-left { display: flex; align-items: center; gap: 16px; min-width: 0; flex: 1; }
  .docs-search-wrap { position: relative; max-width: 340px; flex: 1; min-width: 150px; }
  .docs-search-wrap input { padding-left: 34px !important; padding-right: 52px !important; height: 36px !important; font-size: .85rem !important; background: #f8fafc; }
  .docs-search-ico { position: absolute; left: 10px; top: 50%; transform: translateY(-50%); color: #94a3b8; pointer-events: none; }
  .docs-kbd { position: absolute; right: 8px; top: 50%; transform: translateY(-50%); font-size: .68rem; color: #64748b; background: #fff; border: 1px solid #cbd5e1; border-radius: 4px; padding: 1px 5px; font-family: ui-monospace, monospace; pointer-events: none; }
  .docs-subnav { max-width: 1680px; margin: 0 auto; display: flex; align-items: center; gap: 18px; overflow-x: auto; scrollbar-width: none; border-top: 1px solid #f1f5f9; }
  .docs-subnav::-webkit-scrollbar { display: none; }
  .docs-subtab { padding: 9px 2px; font-size: .84rem; font-weight: 500; color: #475569; text-decoration: none; border-bottom: 2px solid transparent; white-space: nowrap; }
  .docs-subtab:hover { color: #0f172a; }
  .docs-subtab.active { color: var(--rui-primary, #2563eb); border-bottom-color: var(--rui-primary, #2563eb); font-weight: 600; }

  .docs-shell {
    max-width: 1680px; margin: 0 auto;
    display: grid; grid-template-columns: var(--docs-nav-w) minmax(0, 1fr) var(--docs-toc-w);
    align-items: start; min-height: calc(100vh - 102px);
  }
  .docs-sidebar {
    position: sticky; top: 100px; height: calc(100vh - 104px); overflow-y: auto;
    border-right: 1px solid #e2e8f0; padding: 18px 14px 28px;
    background: #fcfcfd;
  }
  .docs-nav-group { margin-bottom: 18px; }
  .docs-nav-title { font-size: .73rem; font-weight: 700; text-transform: uppercase; letter-spacing: .05em; color: #0f172a; padding: 4px 10px 6px; }
  .docs-nav-item {
    display: flex; align-items: center; justify-content: space-between;
    padding: 6px 10px; border-radius: 7px; font-size: .835rem; color: #475569;
    text-decoration: none; transition: background .12s, color .12s;
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .docs-nav-item:hover { background: #f1f5f9; color: #0f172a; }
  .docs-nav-item.active { background: #eff6ff; color: #2563eb; font-weight: 600; }

  .docs-main { min-width: 0; padding: 26px clamp(20px, 3.2vw, 52px) 64px; }
  .docs-article-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; flex-wrap: wrap; border-bottom: 1px solid #e2e8f0; padding-bottom: 16px; margin-bottom: 22px; }
  .docs-article-title { margin: 4px 0 4px; font-size: 1.75rem; font-weight: 700; letter-spacing: -.02em; color: #0f172a; }
  .docs-article-sub { margin: 0; font-size: .83rem; color: #64748b; }
  .docs-head-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }

  .docs-body { font-size: .965rem; line-height: 1.75; color: #1e293b; max-width: 100%; }
  .docs-body h1, .docs-body h2, .docs-body h3, .docs-body h4 { line-height: 1.3; margin: 1.75rem 0 .75rem; color: #0f172a; scroll-margin-top: 112px; }
  .docs-body h1:first-child, .docs-body h2:first-child { margin-top: 0; }
  .docs-body h1 { font-size: 1.55rem; }
  .docs-body h2 { font-size: 1.28rem; padding-top: .35rem; border-top: 1px solid #f1f5f9; }
  .docs-body h3 { font-size: 1.07rem; }
  .docs-body p { margin: 0 0 .95rem; }
  .docs-body ul, .docs-body ol { margin: 0 0 1rem; padding-left: 1.45rem; }
  .docs-body li { margin: .32rem 0; }
  .docs-body pre { position: relative; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 9px; padding: 14px 16px; overflow: auto; font-size: .83rem; line-height: 1.55; margin: 0 0 1rem; }
  .docs-body code { background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 4px; padding: 1px 5px; font-size: .84em; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .docs-body pre code { background: none; border: 0; padding: 0; font-size: inherit; }
  .docs-body blockquote { margin: 0 0 1rem; padding: .7rem 1rem; border-left: 3px solid var(--rui-primary, #2563eb); background: #f8fafc; color: #475569; border-radius: 0 8px 8px 0; }
  .docs-body blockquote p { margin: 0; }
  .docs-body hr { border: 0; border-top: 1px solid #e2e8f0; margin: 1.5rem 0; }
  .docs-body img { max-width: 100%; height: auto; border-radius: 8px; }
  .docs-body table { width: 100%; }
  .docs-hit { padding: 14px 16px; border: 1px solid #e2e8f0; border-radius: 10px; background: #fff; margin-bottom: 12px; }
  .docs-hit ul { margin: 6px 0 0; padding-left: 1.2rem; }
  .docs-hit li { margin: .25rem 0; font-size: .85rem; color: #64748b; }

  .docs-toc {
    position: sticky; top: 100px; max-height: calc(100vh - 108px); overflow-y: auto;
    padding: 26px 18px 28px 8px;
  }
  .docs-toc-title { font-size: .72rem; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: #64748b; margin: 0 0 10px; }
  .docs-toc-list { border-left: 1px solid #e2e8f0; padding-left: 0; list-style: none; margin: 0; }
  .docs-toc-link { display: block; padding: 4px 10px; font-size: .79rem; color: #64748b; text-decoration: none; border-left: 2px solid transparent; margin-left: -1px; line-height: 1.35; }
  .docs-toc-link:hover { color: #0f172a; }
  .docs-toc-link.active { color: #2563eb; border-left-color: #2563eb; font-weight: 600; }
  .docs-toc-link.lvl-3 { padding-left: 20px; font-size: .76rem; }

  .docs-mobile-menu-btn { display: none; }
  @media (max-width: 1200px) {
    .docs-shell { grid-template-columns: var(--docs-nav-w) minmax(0, 1fr); }
    .docs-toc { display: none; }
  }
  @media (max-width: 900px) {
    .docs-mobile-menu-btn { display: inline-flex; }
    .docs-shell { grid-template-columns: minmax(0, 1fr); }
    .docs-sidebar {
      display: none; position: fixed; top: 96px; left: 0; bottom: 0; width: 280px; z-index: 70;
      box-shadow: 0 16px 40px rgba(15,23,42,.18); height: auto;
    }
    .docs-sidebar.open { display: block; }
    .docs-main { padding: 18px 16px 48px; }
    .docs-article-title { font-size: 1.35rem; }
  }
  @media (max-width: 640px) {
    .docs-nav-row { flex-wrap: wrap; padding: 8px 0; }
    .docs-search-wrap { order: 3; min-width: 100%; max-width: 100%; }
    .docs-kbd { display: none; }
  }
</style>"""


def _docs_breadcrumb(rel_cur: str) -> str:
    parts = [p for p in (rel_cur or "").split("/") if p]
    chunks = ['<a href="/docs">Docs</a>']
    acc: list[str] = []
    for idx, part in enumerate(parts):
        acc.append(part)
        url = "/docs?path=" + urllib.parse.quote("/".join(acc))
        label = html.escape(part)
        chunks.append('<span class="sep">/</span>')
        chunks.append(f"<strong>{label}</strong>" if idx == len(parts) - 1 else f'<a href="{url}">{label}</a>')
    if not parts:
        chunks.append('<span class="sep">/</span><strong>root</strong>')
    return "".join(chunks)


def _docs_page(
    title: str,
    subtitle: str,
    breadcrumb: str,
    body: str,
    current_rel: str = "",
    actions_html: str = "",
    raw_path: str = "",
) -> str:
    css = _load_runui_css()
    assets = (
        f"<style>{css}</style>" if css else '<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui.css?v=20261221_global">'
    ) + _DOCS_EXTRA_CSS
    sidebar_html = _docs_sidebar_tree(current_rel)
    cur_norm = (current_rel or "").strip("/")
    tab_all = " active" if not cur_norm else ""
    tab_ui = " active" if cur_norm in ("ui-guide", "runui", "run-ui") else ""
    tab_agents = " active" if cur_norm.startswith("7-ai-agents") or cur_norm == "AGENTS.md" else ""
    tab_inc = " active" if cur_norm.startswith("incidents") else ""
    raw_attr = html.escape(raw_path, quote=True) if raw_path else ""
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} — Firm Docs</title>
  {assets}
  <script src="https://ui.rohan.run.place/run-ui.js?v=20261221_global" defer></script>
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui-loader.css?v=20261219">
<script src="https://ui.rohan.run.place/run-ui-loader.js?v=20261219" defer></script>
</head>
<body>
  <header class="docs-navbar">
    <div class="docs-nav-row">
      <div class="docs-nav-left">
        <button type="button" class="rui-btn rui-btn-secondary rui-btn-sm docs-mobile-menu-btn" onclick="document.getElementById('docsSidebar').classList.toggle('open')">☰ Menu</button>
        <a class="rui-brand" href="/docs">
          <div class="rui-brand-logo">R</div>
          <div>
            <h1 class="rui-brand-title">Firm API &amp; Docs</h1>
            <p class="rui-brand-sub"><span class="rui-dot rui-dot-success"></span> Knowledge base · internal</p>
          </div>
        </a>
        <form class="docs-search-wrap" action="/docs" method="get" role="search">
          <svg class="docs-search-ico" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
          <input id="docsSearchInput" class="rui-input" type="search" name="q" placeholder="Search documentation…" aria-label="Search documentation">
          <span class="docs-kbd">Ctrl K</span>
        </form>
      </div>
      <div class="rui-nav-actions">
        <a class="rui-btn rui-btn-secondary rui-btn-sm" href="/">Internal Hub</a>
        <a class="rui-btn rui-btn-secondary rui-btn-sm" href="/api/docs/tree">JSON Tree</a>
        <a class="rui-user-badge" href="https://auth.rohan.run.place/whoami" data-rui-user-badge><img class="rui-avatar-img" src="https://auth.rohan.run.place/whoami/avatar" alt="User"><div><div class="rui-user-name">Profile</div><div class="rui-user-role">...</div></div></a>
      </div>
    </div>
    <nav class="docs-subnav" aria-label="Documentation sections">
      <a class="docs-subtab{tab_all}" href="/docs">All Docs</a>
      <a class="docs-subtab{tab_ui}" href="/docs?path=ui-guide">RunUI Guide</a>
      <a class="docs-subtab{tab_agents}" href="/docs?path=7-ai-agents/agent-instructions.md">Agent Guides</a>
      <a class="docs-subtab" href="/docs?path=7-ai-agents/web-search-and-fetch-api.md">Search &amp; Fetch API</a>
      <a class="docs-subtab{tab_inc}" href="/docs?path=incidents.md">Incidents Index</a>
      <a class="docs-subtab" href="https://incidents.rohan.run.place/">Incident Viewer ↗</a>
    </nav>
  </header>

  <div class="docs-shell">
    <aside id="docsSidebar" class="docs-sidebar" aria-label="Documentation tree">
      {sidebar_html}
    </aside>

    <main class="docs-main">
      <nav class="rui-breadcrumb" style="margin-bottom:10px;">{breadcrumb}</nav>
      <div class="docs-article-head">
        <div>
          <h1 class="docs-article-title">{html.escape(title)}</h1>
          <p class="docs-article-sub">{subtitle}</p>
        </div>
        <div class="docs-head-actions">
          {f'<button type="button" class="rui-btn rui-btn-secondary rui-btn-sm" id="copyMdBtn" data-raw="/api/docs/read?path={raw_attr}">Copy Markdown</button>' if raw_path else ''}
          {actions_html}
        </div>
      </div>
      {body}
    </main>

    <aside class="docs-toc" aria-label="On this page">
      <div class="docs-toc-title">On This Page</div>
      <ul id="docsTocList" class="docs-toc-list">
        <li><span class="docs-toc-link" style="color:#94a3b8;">Document index</span></li>
      </ul>
    </aside>
  </div>

  <script>
  (function(){{
    document.addEventListener('keydown', function(e){{
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {{
        e.preventDefault();
        var inp = document.getElementById('docsSearchInput');
        if (inp) inp.focus();
      }}
    }});
    var copyBtn = document.getElementById('copyMdBtn');
    if (copyBtn) {{
      copyBtn.addEventListener('click', async function(){{
        try {{
          var r = await fetch(copyBtn.dataset.raw);
          var t = await r.text();
          await navigator.clipboard.writeText(t);
          copyBtn.textContent = 'Copied!';
          setTimeout(function(){{ copyBtn.textContent = 'Copy Markdown'; }}, 1800);
        }} catch(e) {{}}
      }});
    }}
    var toc = document.getElementById('docsTocList');
    var article = document.querySelector('.docs-body');
    if (toc && article) {{
      var headings = Array.from(article.querySelectorAll('h1[id], h2[id], h3[id]'));
      if (headings.length) {{
        toc.innerHTML = '';
        headings.forEach(function(h, idx){{
          var li = document.createElement('li');
          var a = document.createElement('a');
          a.href = '#' + h.id;
          a.textContent = h.textContent;
          a.className = 'docs-toc-link' + (h.tagName === 'H3' ? ' lvl-3' : '') + (idx === 0 ? ' active' : '');
          li.appendChild(a);
          toc.appendChild(li);
        }});
        if ('IntersectionObserver' in window) {{
          var obs = new IntersectionObserver(function(entries){{
            entries.forEach(function(entry){{
              if (entry.isIntersecting) {{
                toc.querySelectorAll('.docs-toc-link').forEach(function(l){{ l.classList.remove('active'); }});
                var active = toc.querySelector('a[href="#' + CSS.escape(entry.target.id) + '"]');
                if (active) active.classList.add('active');
              }}
            }});
          }}, {{ rootMargin: '-90px 0px -70% 0px' }});
          headings.forEach(function(h){{ obs.observe(h); }});
        }}
      }}
    }}
  }})();
  </script>
</body>
</html>"""


def _search_docs(term: str) -> list[dict]:
    matches: list[dict] = []
    for root, dirs, names in os.walk(DOCS_ROOT):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(names):
            if name.startswith(".") or not name.endswith((".md", ".txt", ".yml", ".yaml", ".json", ".sh", ".py")):
                continue
            full = os.path.join(root, name)
            try:
                if os.path.getsize(full) > 512 * 1024:
                    continue
                lines = open(full, "r", encoding="utf-8", errors="replace").read().splitlines()
            except Exception:
                continue
            hits = []
            for idx, line in enumerate(lines, 1):
                if term in line.lower():
                    hits.append({"line": idx, "text": line.strip()[:180]})
                    if len(hits) >= 5:
                        break
            if hits or term in name.lower():
                matches.append({"path": os.path.relpath(full, DOCS_ROOT), "matches": hits})
                if len(matches) >= 30:
                    return matches
    return matches


@app.get("/docs", response_class=HTMLResponse)
async def docs_browser(path: str = "", q: str = ""):
    term = (q or "").strip()
    if term:
        if len(term) < 2:
            body = '<div class="rui-alert rui-alert-warning">Enter at least 2 characters to search.</div>'
            return HTMLResponse(_docs_page("Search docs", "Type a longer query.", _docs_breadcrumb(""), body))
        results = _search_docs(term.lower())
        if results:
            chunks = ['<div class="docs-body">']
            for item in results:
                rel = item["path"]
                chunks.append(
                    f'<div class="docs-hit"><a href="/docs?path={urllib.parse.quote(rel)}">'
                    f"<strong>{html.escape(rel)}</strong></a>"
                )
                if item["matches"]:
                    chunks.append("<ul>")
                    for hit in item["matches"]:
                        chunks.append(
                            f'<li><code>{hit["line"]}</code> {html.escape(hit["text"])}</li>'
                        )
                    chunks.append("</ul>")
                chunks.append("</div>")
            chunks.append("</div>")
            body = "".join(chunks)
            subtitle = f'{len(results)} file(s) matching “{html.escape(term)}”'
        else:
            body = '<div class="rui-alert rui-alert-info">No documents matched your search.</div>'
            subtitle = f'No matches for “{html.escape(term)}”'
        return HTMLResponse(_docs_page("Search results", subtitle, _docs_breadcrumb(""), body))

    if path.strip("/") in ("ui-guide", "runui", "run-ui"):
        guide_path = "/run-ui/AGENT_GUIDE.md"
        try:
            content = open(guide_path, "r", encoding="utf-8", errors="replace").read()
        except Exception:
            raise HTTPException(status_code=503, detail="RunUI guide is not mounted at /run-ui")
        actions = (
            '<a class="rui-btn rui-btn-secondary rui-btn-sm" href="https://ui.rohan.run.place/">Component gallery</a>'
            '<a class="rui-btn rui-btn-secondary rui-btn-sm" href="https://ui.rohan.run.place/tokens.json">Design tokens</a>'
        )
        body = '<div class="docs-body">' + _render_markdown(content) + "</div>"
        return HTMLResponse(
            _docs_page(
                "RunUI — UI framework guide",
                "Firm-wide light & royal-blue design system used by every internal application",
                '<a href="/docs">Docs</a><span class="sep">/</span><strong>RunUI guide</strong>',
                body,
                current_rel="ui-guide",
                actions_html=actions,
            )
        )

    if path.strip("/") == "AGENTS.md" and not os.path.exists(os.path.join(DOCS_ROOT, "AGENTS.md")):
        path = "7-ai-agents/agent-instructions.md"
    target = _safe_doc_path(path)
    if not os.path.exists(target):
        raise HTTPException(status_code=404, detail="Not found")

    if os.path.isfile(target):
        rel = os.path.relpath(target, DOCS_ROOT)
        if os.path.getsize(target) > 2 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="File too large (>2 MiB)")
        content = open(target, "r", encoding="utf-8", errors="replace").read()
        parent = os.path.dirname(rel)
        try:
            rendered = _render_markdown(content, current_rel=rel)
        except Exception:
            rendered = "<pre>" + html.escape(content) + "</pre>"
        size = _fmt_size(os.path.getsize(target))
        updated = datetime.datetime.fromtimestamp(
            os.path.getmtime(target), tz=datetime.timezone.utc
        ).strftime("%b %d, %Y · %H:%M UTC")
        actions = (
            f'<a class="rui-btn rui-btn-secondary rui-btn-sm" href="/docs?path={urllib.parse.quote(parent)}">&larr; Folder</a>'
            f'<a class="rui-btn rui-btn-secondary rui-btn-sm" href="/api/docs/read?path={urllib.parse.quote(rel)}">Raw</a>'
        )
        body = '<div class="docs-body">' + rendered + "</div>"
        return HTMLResponse(
            _docs_page(
                os.path.basename(rel),
                f"{rel} · {size} · updated {updated}",
                _docs_breadcrumb(rel),
                body,
                current_rel=rel,
                actions_html=actions,
                raw_path=urllib.parse.quote(rel),
            )
        )

    rel_cur = "" if target == DOCS_ROOT else os.path.relpath(target, DOCS_ROOT)
    rows = []
    if not rel_cur:
        rows.append(
            '<tr><td><a href="/docs?path=ui-guide"><strong>RunUI — UI framework guide</strong></a></td>'
            '<td><span class="rui-badge rui-badge-primary">Guide</span></td><td>—</td><td>—</td></tr>'
        )
    if rel_cur:
        parent = os.path.dirname(rel_cur)
        rows.append(
            f'<tr><td><a href="/docs?path={urllib.parse.quote(parent)}">&larr; Parent directory</a></td>'
            '<td><span class="rui-badge rui-badge-neutral">Folder</span></td><td>—</td><td>—</td></tr>'
        )
    for name in sorted(os.listdir(target)):
        if name.startswith("."):
            continue
        full = os.path.join(target, name)
        rel = os.path.relpath(full, DOCS_ROOT)
        url = "/docs?path=" + urllib.parse.quote(rel)
        if os.path.isdir(full):
            badge = '<span class="rui-badge rui-badge-primary">Folder</span>'
            size_col = "—"
            updated_col = "—"
        else:
            ext = os.path.splitext(name)[1].lower().lstrip(".")
            label = {"md": "Markdown", "yml": "YAML", "yaml": "YAML", "json": "JSON",
                     "sh": "Shell", "py": "Python", "txt": "Text"}.get(ext, ext.upper() or "File")
            badge = f'<span class="rui-badge rui-badge-neutral">{html.escape(label)}</span>'
            size_col = _fmt_size(os.path.getsize(full))
            updated_col = datetime.datetime.fromtimestamp(
                os.path.getmtime(full), tz=datetime.timezone.utc
            ).strftime("%b %d, %Y")
        rows.append(
            f'<tr><td><a href="{url}"><strong>{html.escape(name)}</strong></a></td>'
            f"<td>{badge}</td><td>{size_col}</td><td>{updated_col}</td></tr>"
        )
    table = (
        '<div class="rui-table-wrap"><table class="rui-table">'
        "<thead><tr><th>Name</th><th>Type</th><th>Size</th><th>Updated</th></tr></thead>"
        "<tbody>" + "".join(rows) + "</tbody></table></div>"
    )
    folder_title = "/" + rel_cur if rel_cur else "Firm Documentation"
    subtitle = f"{len(rows)} entr{'y' if len(rows) == 1 else 'ies'} · mounted from /home/ubuntu/Memory"
    return HTMLResponse(_docs_page(folder_title, subtitle, _docs_breadcrumb(rel_cur), table, current_rel=rel_cur))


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


@app.post("/api/oauth-callback")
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


@app.post("/api/sandboxes/{sandbox}/expose/{port}")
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



def _find_avatar_file(user: str) -> Optional[str]:
    if not user:
        return None
    san = sanitize(user)
    for base in (user, san, f"{user}@rohan.run.place"):
        for ext in (".jpg", ".jpeg", ".png", ".webp", ""):
            p = os.path.join("/avatars", f"{base}{ext}")
            if os.path.isfile(p):
                return p
    return None



def _decode_lldap_attr(raw) -> bytes:
    if raw is None:
        return b""
    b = bytes(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw).encode("utf-8")
    if len(b) >= 8:
        try:
            ln = struct.unpack("<Q", b[:8])[0]
            if ln == len(b) - 8:
                return b[8:]
        except Exception:
            pass
    return b


def _dynamic_lldap_role(groups: list, persona: str = "", role_attr: str = "") -> str:
    ra = (role_attr or "").strip()
    if ra:
        return ra
    p = (persona or "").strip()
    if p:
        return p.split("—")[0].split(" - ")[0].strip()
    specific = [g for g in (groups or []) if not g.startswith("lldap_") and g != "users"]
    src = specific or list(groups or [])
    if len(src) > 3:
        return f"{' · '.join(src[:3])} (+{len(src) - 3})"
    return " · ".join(src)


def _lldap_avatar_bytes(user: str):
    if not user or not os.path.exists(LLDAP_DB_PATH):
        return None
    try:
        conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True)
        row = conn.execute(
            "SELECT user_attribute_value FROM user_attributes WHERE user_attribute_user_id=? AND user_attribute_name='avatar'",
            (user,),
        ).fetchone()
        conn.close()
        if row and row[0]:
            data = _decode_lldap_attr(row[0])
            if data[:3] == b"\xff\xd8\xff":
                return data, "image/jpeg"
            if data[:8] == b"\x89PNG\r\n\x1a\n":
                return data, "image/png"
    except Exception:
        pass
    return None


def _default_avatar_svg(user: str) -> str:
    initials = html.escape((user or "?").strip()[:2].upper() or "?")
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">'
        '<rect width="128" height="128" rx="16" fill="#2563eb"/>'
        f'<text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" '
        'font-family="Plus Jakarta Sans,Inter,sans-serif" font-size="48" font-weight="700" fill="#ffffff">'
        f'{initials}</text></svg>'
    )


def _load_runui_css() -> str:
    try:
        with open("/run-ui/run-ui.css") as f:
            return f.read()
    except Exception:
        return ""


def _render_kv_table(obj: dict) -> str:
    if not obj:
        return '<tr><td class="rui-text-muted">No records stored</td></tr>'
    rows = []
    for k, v in obj.items():
        val = json.dumps(v) if isinstance(v, (dict, list)) else ("—" if v is None or v == "" else str(v))
        rows.append(
            f'<tr><th style="width:38%">{html.escape(str(k))}</th>'
            f'<td class="rui-mono" style="word-break:break-all">{html.escape(val)}</td></tr>'
        )
    return "".join(rows)


def _fmt_human_ts(val) -> str:
    if val is None or val == "":
        return "—"
    try:
        if isinstance(val, (int, float)) or (isinstance(val, str) and val.replace(".", "", 1).isdigit()):
            n = float(val)
            if n > 1e12:
                n /= 1000.0
            return datetime.datetime.fromtimestamp(n, tz=datetime.timezone.utc).strftime("%b %d, %Y · %H:%M UTC")
        s = str(val).replace("Z", "+00:00")
        return datetime.datetime.fromisoformat(s).strftime("%b %d, %Y · %H:%M UTC")
    except Exception:
        return str(val)


def _render_whoami_html(data: dict) -> str:
    css = _load_runui_css()
    sso = data.get("sso") or {}
    lldap = data.get("lldap") or {}
    profile = lldap.get("profile") or {}
    groups = lldap.get("groups") or sso.get("remote_groups") or []
    gw = data.get("gateway") or {}
    fs_info = data.get("filesystem") or {}
    session = gw.get("session") or {}
    offb = gw.get("offboarding") or {}

    user = sso.get("remote_user") or "guest"
    badge_obj = data.get("badge") or {}
    display_name = badge_obj.get("full_name") or profile.get("display_name") or sso.get("remote_name") or user
    email = profile.get("email") or sso.get("remote_email") or "—"
    avatar_stored = (_find_avatar_file(user) is not None) or (_lldap_avatar_bytes(user) is not None)
    auth_mode = "Client Certificate (mTLS)" if sso.get("ssl_client_verify") == "SUCCESS" else "Authelia SSO + 2FA"
    role_title = badge_obj.get("role") or _dynamic_lldap_role(groups)

    ws_ip = session.get("ip") or "Standby"
    ws_state = "Active Session" if session.get("ip") else "No Active Browser"
    last_active_human = _fmt_human_ts(session.get("last_active"))
    created_human = _fmt_human_ts(profile.get("creation_date"))
    account_state = (offb.get("state") or "active").title()

    shown_groups = groups[:5]
    extra_groups = len(groups) - len(shown_groups)
    group_badges = "".join(
        f'<span class="rui-badge rui-badge-primary">{html.escape(g)}</span>' for g in shown_groups
    )
    if extra_groups > 0:
        group_badges += f'<span class="rui-badge rui-badge-neutral">+{extra_groups} more</span>'
    if not group_badges:
        group_badges = '<span class="rui-badge rui-badge-neutral">Standard User</span>'

    audits = gw.get("audit_log") or []
    if audits:
        audit_rows = "".join(
            f'<tr><td class="rui-mono">{html.escape(str(a.get("ts") or a.get("created_at") or "—"))}</td>'
            f'<td>{html.escape(str(a.get("action") or "—"))}</td>'
            f'<td>{html.escape(str(a.get("actor") or "—"))}</td>'
            f'<td>{html.escape(str(a.get("target") or "—"))}</td>'
            f'<td><span class="rui-badge rui-badge-neutral">{html.escape(str(a.get("result") or "—"))}</span></td>'
            f'<td class="rui-text-muted">{html.escape(str(a.get("detail") or ""))}</td></tr>'
            for a in audits
        )
        exec_audit_rows = "".join(
            f'<tr><td><strong>{html.escape(str(a.get("action") or "Activity").replace("_", " ").title())}</strong></td>'
            f'<td class="rui-text-muted">{html.escape(str(a.get("detail") or "Completed"))}</td>'
            f'<td><span class="rui-badge rui-badge-success">{html.escape(str(a.get("result") or "ok").title())}</span></td>'
            f'<td class="rui-text-muted">{html.escape(_fmt_human_ts(a.get("ts") or a.get("created_at")))}</td></tr>'
            for a in audits[:6]
        )
    else:
        audit_rows = '<tr><td colspan="6" class="rui-text-muted">No audit events found for this user</td></tr>'
        exec_audit_rows = '<tr><td colspan="4" class="rui-text-muted">No recent account activity recorded.</td></tr>'

    lldap_merged = dict(profile)
    lldap_merged["groups"] = groups
    lldap_merged["attributes"] = lldap.get("attributes") or {}
    lldap_merged["avatar_source"] = "stored (/avatars)" if avatar_stored else "default (initials SVG)"

    session_merged = dict(session or {"status": "no active browser session"})
    session_merged.update(fs_info)

    lifecycle_merged = dict(offb or {"state": "active"})
    lifecycle_merged["network_policy"] = gw.get("network_policy") or []

    raw_json = html.escape(json.dumps(data, indent=2, default=str))

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WhoAmI · {html.escape(display_name)}</title>
  <style>{css}</style>
  <link rel="stylesheet" href="https://ui.rohan.run.place/run-ui-loader.css?v=20261219">
  <script src="https://ui.rohan.run.place/run-ui-loader.js?v=20261219" defer></script>
  <style>
    .mode-switch {{
      display: inline-flex;
      background: var(--rui-surface-subtle, #f1f5f9);
      border: 1px solid var(--rui-border, #e2e8f0);
      border-radius: var(--rui-radius, 6px);
      padding: 2px;
      gap: 2px;
    }}
    .mode-btn {{
      border: none;
      background: transparent;
      color: var(--rui-text-muted, #64748b);
      font-family: inherit;
      font-size: 0.78rem;
      font-weight: 600;
      padding: 5px 12px;
      border-radius: 4px;
      cursor: pointer;
      transition: all 0.15s ease;
    }}
    .mode-btn.active {{
      background: var(--rui-surface, #ffffff);
      color: var(--rui-primary, #2563eb);
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.08);
    }}
    .exec-hero {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      flex-wrap: wrap;
    }}
    .exec-profile {{ display: flex; align-items: center; gap: 20px; }}
    .exec-avatar {{
      width: 78px; height: 78px;
      border-radius: 12px;
      object-fit: cover;
      border: 1px solid var(--rui-border, #e2e8f0);
      background: #eff6ff;
      flex-shrink: 0;
    }}
    .exec-name {{ margin: 0; font-size: 1.35rem; font-weight: 700; color: var(--rui-text, #0f172a); letter-spacing: -0.02em; }}
    .exec-meta {{ margin: 4px 0 10px; font-size: 0.875rem; color: var(--rui-text-muted, #64748b); }}
    .view-hidden {{ display: none !important; }}
  </style>
</head>
<body>
  <header class="rui-navbar">
    <a class="rui-brand" href="/whoami">
      <div class="rui-brand-logo">ID</div>
      <div>
        <h1 class="rui-brand-title">My Identity</h1>
        <p class="rui-brand-sub"><span class="rui-dot rui-dot-success"></span> Read-Only · rohan.run.place</p>
      </div>
    </a>
    <div class="rui-nav-actions">
      <div class="mode-switch" role="group" aria-label="View Mode">
        <button type="button" class="mode-btn active" id="btnExec" onclick="setMode('exec')">Executive</button>
        <button type="button" class="mode-btn" id="btnDev" onclick="setMode('dev')">Developer</button>
      </div>
      <a class="rui-user-badge" href="/whoami" title="{html.escape(email)}">
        <img class="rui-avatar-img" src="/whoami/avatar" alt="{html.escape(display_name)}">
        <div>
          <div class="rui-user-name">{html.escape(display_name)}</div>
          <div class="rui-user-role">{html.escape(role_title)}</div>
        </div>
      </a>
      <a class="rui-btn rui-btn-secondary rui-btn-sm" href="https://auth.rohan.run.place/">Portal</a>
      <a class="rui-btn rui-btn-primary rui-btn-sm" href="https://auth.rohan.run.place/settings">2FA Settings</a>
    </div>
  </header>

  <main class="rui-container">
    <!-- Profile Hero (Shared) -->
    <section class="rui-card rui-mb-4">
      <div class="exec-hero">
        <div class="exec-profile">
          <img class="exec-avatar" src="/whoami/avatar" alt="{html.escape(display_name)}">
          <div>
            <h2 class="exec-name">{html.escape(display_name)}</h2>
            <div class="exec-meta">{html.escape(role_title)} · <span class="rui-mono">@{html.escape(user)}</span> · {html.escape(email)}</div>
            <div class="rui-flex rui-gap-2" style="flex-wrap:wrap;">{group_badges}</div>
          </div>
        </div>
        <div class="rui-flex rui-gap-2" style="flex-wrap:wrap;">
          <span class="rui-badge rui-badge-success"><span class="rui-dot rui-dot-success"></span> {html.escape(account_state)}</span>
          <span class="rui-badge rui-badge-primary">{html.escape(auth_mode)}</span>
        </div>
      </div>
    </section>

    <!-- ==================== EXECUTIVE MODE ==================== -->
    <div id="viewExec">
      <div class="rui-kpi-grid rui-mb-4">
        <div class="rui-kpi-card">
          <div class="rui-kpi-label">Access Role</div>
          <div class="rui-kpi-value" style="font-size:1.15rem;">{html.escape(role_title)}</div>
          <div class="rui-kpi-meta">{len(groups)} assigned group{"s" if len(groups) != 1 else ""}</div>
        </div>
        <div class="rui-kpi-card">
          <div class="rui-kpi-label">Authentication</div>
          <div class="rui-kpi-value" style="font-size:1.1rem;">Verified</div>
          <div class="rui-kpi-meta">{html.escape(auth_mode)}</div>
        </div>
        <div class="rui-kpi-card">
          <div class="rui-kpi-label">Cloud Workspace</div>
          <div class="rui-kpi-value" style="font-size:1.15rem;">{html.escape(ws_state)}</div>
          <div class="rui-kpi-meta">{html.escape(ws_ip if session.get("ip") else "Ready on demand")}</div>
        </div>
        <div class="rui-kpi-card">
          <div class="rui-kpi-label">Member Since</div>
          <div class="rui-kpi-value" style="font-size:1.05rem;">{html.escape(created_human.split(" · ")[0])}</div>
          <div class="rui-kpi-meta">Directory Account</div>
        </div>
      </div>

      <div class="rui-grid-2 rui-mb-4">
        <section class="rui-card">
          <div class="rui-card-header">
            <div>
              <h2 class="rui-card-title">Personal Details</h2>
              <p class="rui-card-subtitle">Information stored in the firm directory</p>
            </div>
          </div>
          <div class="rui-table-wrap">
            <table class="rui-table">
              <tbody>
                <tr><th style="width:40%">Full Name</th><td>{html.escape(display_name)}</td></tr>
                <tr><th>Username</th><td class="rui-mono">@{html.escape(user)}</td></tr>
                <tr><th>Email Address</th><td>{html.escape(email)}</td></tr>
                <tr><th>Account Created</th><td>{html.escape(created_human)}</td></tr>
                <tr><th>Profile Photo</th><td>{html.escape("Custom photo on file" if avatar_stored else "Default initials badge")}</td></tr>
              </tbody>
            </table>
          </div>
        </section>

        <section class="rui-card">
          <div class="rui-card-header">
            <div>
              <h2 class="rui-card-title">Workspace &amp; Security</h2>
              <p class="rui-card-subtitle">Your provisioned environment &amp; standing</p>
            </div>
          </div>
          <div class="rui-table-wrap">
            <table class="rui-table">
              <tbody>
                <tr><th style="width:40%">Account Standing</th><td><span class="rui-badge rui-badge-success">{html.escape(account_state)}</span></td></tr>
                <tr><th>Cloud Browser</th><td>{html.escape(ws_state)} ({html.escape(ws_ip)})</td></tr>
                <tr><th>Last Workspace Activity</th><td>{html.escape(last_active_human)}</td></tr>
                <tr><th>Personal Storage</th><td>{"Provisioned" if fs_info.get("profile_dir_exists") else "Not yet created"}</td></tr>
                <tr><th>Web Filtering Policy</th><td>{"Active" if fs_info.get("squid_acl_exists") else "Standard"}</td></tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section class="rui-card">
        <div class="rui-card-header">
          <div>
            <h2 class="rui-card-title">Recent Account Activity</h2>
            <p class="rui-card-subtitle">Latest administrative and lifecycle events</p>
          </div>
        </div>
        <div class="rui-table-wrap">
          <table class="rui-table">
            <thead><tr><th>Event</th><th>Details</th><th>Status</th><th>When</th></tr></thead>
            <tbody>{exec_audit_rows}</tbody>
          </table>
        </div>
      </section>
    </div>

    <!-- ==================== DEVELOPER MODE ==================== -->
    <div id="viewDev" class="view-hidden">
      <div class="rui-grid-2 rui-mb-4">
        <section class="rui-card">
          <div class="rui-card-header">
            <h2 class="rui-card-title">SSO &amp; Request Headers</h2>
            <span class="rui-badge rui-badge-primary">Live Session</span>
          </div>
          <div class="rui-table-wrap"><table class="rui-table"><tbody>{_render_kv_table(sso)}</tbody></table></div>
        </section>

        <section class="rui-card">
          <div class="rui-card-header">
            <h2 class="rui-card-title">LLDAP Directory Profile</h2>
            <span class="rui-badge rui-badge-neutral">users.db</span>
          </div>
          <div class="rui-table-wrap"><table class="rui-table"><tbody>{_render_kv_table(lldap_merged)}</tbody></table></div>
        </section>
      </div>

      <div class="rui-grid-2 rui-mb-4">
        <section class="rui-card">
          <div class="rui-card-header">
            <h2 class="rui-card-title">Cloud Browser &amp; Network</h2>
            <span class="rui-badge rui-badge-neutral">gateway.db</span>
          </div>
          <div class="rui-table-wrap"><table class="rui-table"><tbody>{_render_kv_table(session_merged)}</tbody></table></div>
        </section>

        <section class="rui-card">
          <div class="rui-card-header">
            <h2 class="rui-card-title">Lifecycle &amp; Offboarding State</h2>
            <span class="rui-badge rui-badge-neutral">Read-Only</span>
          </div>
          <div class="rui-table-wrap"><table class="rui-table"><tbody>{_render_kv_table(lifecycle_merged)}</tbody></table></div>
        </section>
      </div>

      <section class="rui-card rui-mb-4">
        <div class="rui-card-header">
          <h2 class="rui-card-title">Recent Audit Events</h2>
        </div>
        <div class="rui-table-wrap">
          <table class="rui-table">
            <thead><tr><th>Timestamp</th><th>Action</th><th>Actor</th><th>Target</th><th>Result</th><th>Detail</th></tr></thead>
            <tbody>{audit_rows}</tbody>
          </table>
        </div>
      </section>

      <section class="rui-card">
        <div class="rui-card-header">
          <h2 class="rui-card-title">Raw Stored Record (JSON)</h2>
          <button class="rui-btn rui-btn-secondary rui-btn-sm" onclick="navigator.clipboard.writeText(document.getElementById('rawJson').textContent)">Copy JSON</button>
        </div>
        <pre id="rawJson" class="rui-mono" style="background:#0f172a;color:#e2e8f0;padding:14px;border-radius:var(--rui-radius,6px);overflow:auto;font-size:.78rem;margin:0;">{raw_json}</pre>
      </section>
    </div>
  </main>

  <script>
    function setMode(mode) {{
      const isDev = mode === 'dev';
      document.getElementById('viewExec').classList.toggle('view-hidden', isDev);
      document.getElementById('viewDev').classList.toggle('view-hidden', !isDev);
      document.getElementById('btnExec').classList.toggle('active', !isDev);
      document.getElementById('btnDev').classList.toggle('active', isDev);
      try {{ localStorage.setItem('whoami_mode', mode); }} catch (e) {{}}
    }}
    try {{
      const saved = localStorage.getItem('whoami_mode');
      if (saved === 'dev' || saved === 'exec') setMode(saved);
    }} catch (e) {{}}
  </script>
</body>
</html>"""


def _collect_whoami_data(request: Request) -> dict:
    user, groups = request_identity(request)
    if not user:
        source = request.client.host if request.client else ""
        row = query("SELECT username, groups FROM sessions WHERE ip = ?", (source,))
        if row:
            user = row[0]["username"]
            groups = row[0]["groups"] or ""

    sso = {
        "remote_user": user or None,
        "remote_name": request.headers.get("Remote-Name") or None,
        "remote_email": request.headers.get("Remote-Email") or None,
        "remote_groups": [g.strip() for g in groups.split(",") if g.strip()],
        "remote_ip": request.headers.get("X-Real-IP") or (request.client.host if request.client else None),
        "ssl_client_verify": request.headers.get("X-SSL-Client-Verify") or None,
        "ssl_client_dn": request.headers.get("X-SSL-Client-DN") or None,
    }

    lldap_info = {"profile": None, "groups": [], "attributes": {}}
    if user and os.path.exists(LLDAP_DB_PATH):
        try:
            lconn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True)
            lconn.row_factory = sqlite3.Row
            urow = lconn.execute(
                "SELECT user_id, email, display_name, creation_date, uuid, modified_date FROM users WHERE user_id = ?",
                (user,),
            ).fetchone()
            if urow:
                lldap_info["profile"] = dict(urow)
            grows = lconn.execute(
                """
                SELECT g.display_name FROM memberships m
                JOIN groups g ON m.group_id = g.group_id
                WHERE m.user_id = ?
                ORDER BY (SELECT count(*) FROM memberships m2 WHERE m2.group_id = g.group_id) ASC, g.group_id ASC
                """,
                (user,),
            ).fetchall()
            lldap_info["groups"] = [r["display_name"] for r in grows]
            arows = lconn.execute(
                "SELECT user_attribute_name, user_attribute_value FROM user_attributes WHERE user_attribute_user_id = ?",
                (user,),
            ).fetchall()
            attrs = {}
            for r in arows:
                aname = r["user_attribute_name"]
                rawv = _decode_lldap_attr(r["user_attribute_value"])
                if aname == "avatar":
                    attrs[aname] = f"<jpeg/binary {len(rawv)} bytes>"
                else:
                    try:
                        attrs[aname] = rawv.decode("utf-8").strip()
                    except UnicodeDecodeError:
                        attrs[aname] = f"<binary {len(rawv)} bytes>"
            lldap_info["attributes"] = attrs
            lconn.close()
        except Exception as exc:
            lldap_info["error"] = str(exc)

    gateway_info = {"session": None, "offboarding": None, "network_policy": [], "audit_log": []}
    if user:
        srows = query("SELECT * FROM sessions WHERE username = ?", (user,))
        if srows:
            gateway_info["session"] = dict(srows[0])
        orows = query("SELECT * FROM offboarding WHERE username = ?", (user,))
        if orows:
            gateway_info["offboarding"] = dict(orows[0])
        nrows = query("SELECT * FROM network_policy")
        gateway_info["network_policy"] = [dict(r) for r in nrows]
        arows = query(
            "SELECT * FROM offboarding_audit WHERE target = ? OR actor = ? ORDER BY id DESC LIMIT 25",
            (user, user),
        )
        gateway_info["audit_log"] = [dict(r) for r in arows]

    fs_info = {}
    if user:
        san = sanitize(user)
        fs_info["profile_dir_exists"] = os.path.isdir(os.path.join(PROFILES_DIR, san))
        fs_info["squid_acl_exists"] = os.path.isfile(os.path.join(SQUID_USERS_DIR, f"{san}.conf"))
        fs_info["avatar_stored"] = _find_avatar_file(user) is not None

    prof = lldap_info.get("profile") or {}
    attrs = lldap_info.get("attributes") or {}
    fn = str(attrs.get("first_name") or "").strip()
    ln = str(attrs.get("last_name") or "").strip()
    full_name = f"{fn} {ln}".strip() or prof.get("display_name") or sso.get("remote_name") or (user or "guest")
    groups_all = lldap_info.get("groups") or sso.get("remote_groups") or []
    role_str = _dynamic_lldap_role(groups_all, str(attrs.get("persona") or ""), str(attrs.get("role") or ""))
    badge = {
        "user": user or "",
        "first_name": fn,
        "last_name": ln,
        "full_name": full_name,
        "email": prof.get("email") or sso.get("remote_email") or "",
        "role": role_str,
        "groups": groups_all,
        "avatar_url": "https://auth.rohan.run.place/whoami/avatar",
        "whoami_url": "https://auth.rohan.run.place/whoami",
    }
    return {"readonly": True, "badge": badge, "sso": sso, "lldap": lldap_info, "gateway": gateway_info, "filesystem": fs_info}


@app.get("/whoami/avatar")
async def whoami_avatar(request: Request):
    user, _ = request_identity(request)
    if not user:
        source = request.client.host if request.client else ""
        row = query("SELECT username FROM sessions WHERE ip = ?", (source,))
        if row:
            user = row[0]["username"]
    av = _find_avatar_file(user or "")
    if av:
        ext = os.path.splitext(av)[1].lower()
        mt = {".png": "image/png", ".webp": "image/webp", ".svg": "image/svg+xml"}.get(ext, "image/jpeg")
        with open(av, "rb") as f:
            return Response(content=f.read(), media_type=mt, headers={"Cache-Control": "private, max-age=300"})
    lldap_av = _lldap_avatar_bytes(user or "")
    if lldap_av:
        return Response(content=lldap_av[0], media_type=lldap_av[1], headers={"Cache-Control": "private, max-age=300"})
    return Response(content=_default_avatar_svg(user or "?"), media_type="image/svg+xml")


def _whoami_signed_in(request: Request) -> bool:
    """True when the request maps to a real SSO or Selkies workspace identity.

    auth.rohan.run.place is intentionally reachable without a session so the
    login page can load.  The whoami endpoints are not, so callers outside a
    Selkies workspace (and without a valid Authelia session) are sent back to
    the portal to sign in instead of browsing an empty "guest" profile.
    """
    user, _ = request_identity(request)
    if user:
        return True
    source = request.client.host if request.client else ""
    trusted = source in ("127.0.0.1", "::1") or source.startswith("172.18.") or source == NGINX_IP
    if trusted and (request.headers.get("x-ssl-client-verify") or "").upper() == "SUCCESS":
        return True
    return bool(query("SELECT username FROM sessions WHERE ip = ?", (source,)))


@app.get("/api/whoami")
async def api_whoami(request: Request):
    if not _whoami_signed_in(request):
        raise HTTPException(status_code=401, detail="unauthenticated")
    data = _collect_whoami_data(request)
    origin = (request.headers.get("origin") or "").strip()
    headers = {}
    if re.match(r"^https://([a-z0-9-]+\.)?rohan\.run\.place$", origin, re.I):
        headers = {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
            "Vary": "Origin",
        }
    return JSONResponse(content=data, headers=headers)


@app.get("/whoami", response_class=HTMLResponse)
async def whoami_page(request: Request):
    if not _whoami_signed_in(request):
        target = urllib.parse.quote(
            f"https://auth.rohan.run.place{request.url.path}",
            safe="",
        )
        return RedirectResponse(
            f"https://auth.rohan.run.place/?rd={target}",
            status_code=302,
        )
    return HTMLResponse(_render_whoami_html(_collect_whoami_data(request)))
