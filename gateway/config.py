"""Configuration, environment settings, and default DNS/goto registries."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import logging
import os
import threading

log = logging.getLogger("browser-gateway")


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


AUTHELIA_URL = os.getenv("AUTHELIA_URL", "http://authelia:9091").rstrip("/")


DOCKER_HOST = os.getenv("DOCKER_HOST", "tcp://docker-socket-proxy:2375")


MAX_SESSIONS = int(os.getenv("MAX_SESSIONS", "3"))


OPENCODE_OWNER = os.getenv("OPENCODE_WORKSPACE_USER", "rohan")


OPENCODE_PORT = int(os.getenv("OPENCODE_PORT", "4096"))


OPENCODE_READY_TTL = int(os.getenv("OPENCODE_READY_TTL", "15"))


OPENCODE_READY_TIMEOUT = float(os.getenv("OPENCODE_READY_TIMEOUT", "15"))


OPENCODE_FAIL_TTL = int(os.getenv("OPENCODE_FAIL_TTL", "60"))


_opencode_ready_until = 0.0


_opencode_ready_ip = ""


_opencode_fail_until = 0.0


_opencode_fail_reason = ""


_opencode_ready_lock = threading.Lock()


_opencode_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="opencode-ready")


FF_IMAGE = os.getenv("FF_IMAGE", "lscr.io/linuxserver/firefox:latest")


WORKSPACE_IDENTITY_INIT = os.getenv(
    "WORKSPACE_IDENTITY_INIT",
    "/home/ubuntu/Workspace/browser/workspace-identity-init.sh",
)


WORKSPACE_IDENTITY_LABEL = "username-home-v1-fixed-shadow"


NGINX_IP = os.getenv("NGINX_IP", "172.30.0.2")


MAIL_IP = os.getenv("MAIL_IP", "172.30.0.1")


GATEWAY_IP = os.getenv("GATEWAY_IP", "172.30.0.4")


PROFILES_DIR = os.getenv("PROFILES_DIR", "/home/ubuntu/Workspace/browser/profiles")


SQUID_USERS_DIR = os.getenv("SQUID_USERS_DIR", "/home/ubuntu/Workspace/browser/squid/users")


DB_PATH = os.getenv("DB_PATH", "/data/gateway.db")


LLDAP_DB_PATH = os.getenv("LLDAP_DB_PATH", "/lldap_data/users.db")


ADMIN_IPS_FILE = os.path.join(SQUID_USERS_DIR, "admin_ips.txt")


ADULT_EXEMPT_IPS_FILE = os.path.join(SQUID_USERS_DIR, "adult_exempt_ips.txt")


OFFBOARD_DEFAULT_RETENTION_DAYS = int(os.getenv("OFFBOARD_RETENTION_DAYS", "30"))


IDLE_PAUSE_MINUTES = int(os.getenv("IDLE_PAUSE_MINUTES", os.getenv("IDLE_MINUTES", "20")))


IDLE_STOP_MINUTES = int(os.getenv("IDLE_STOP_MINUTES", "1440"))


ALLOWED_GROUPS = {
    g.strip().lower()
    for g in os.getenv("ALLOWED_GROUPS", "admins,apps-all,ai-dev-core,browser,myapps").split(",")
    if g.strip()
}


ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")


# LLDAP groups whose members must never get a Selkies workspace
# (service and agent accounts). Deny wins over ALLOWED_GROUPS.
NO_SELKIES_GROUPS = {
    g.strip().lower()
    for g in os.getenv("NO_SELKIES_GROUPS", "no-selkies-workspace").split(",")
    if g.strip()
}


ADGUARD_USER = os.getenv("ADGUARD_USER", "admin")


ADGUARD_PASS = os.getenv("ADGUARD_PASS", "")


TZ = os.getenv("TZ", "Asia/Kolkata")


SHARE_SECRET = os.getenv("SHARE_SECRET", "")


SHARE_BASE_DOMAIN = os.getenv("SHARE_BASE_DOMAIN", "share.rohan.run.place").strip(".")


SHARE_DEFAULT_TTL = int(os.getenv("SHARE_DEFAULT_TTL", "3600"))


SHARE_MAX_TTL = int(os.getenv("SHARE_MAX_TTL", "86400"))


SHARE_TOKEN_SYNC_TTL = int(os.getenv("SHARE_TOKEN_SYNC_TTL", "3"))


SHARE_TAKEOVER_WINDOW = int(os.getenv("SHARE_TAKEOVER_WINDOW", "75"))


SHARE_MIN_TTL = int(os.getenv("SHARE_MIN_TTL", "300"))


SHARE_ALLOWED_GROUPS = {
    g.strip().lower()
    for g in os.getenv(
        "SHARE_ALLOWED_GROUPS", "admins,apps-all,ai-dev-core,browser,myapps"
    ).split(",")
    if g.strip()
}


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


TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
DIST_DIR = Path(__file__).resolve().parent.parent / "dist"


def load_template(name: str) -> str:
    return (TEMPLATES_DIR / name).read_text(encoding="utf-8")


def ui_html(page: str, fallback: str) -> str:
    """React+Vite build (dist/<page>.html) when present, else legacy template.

    Read per request so removing dist/ is an instant UI rollback with no
    container restart. Auth/SSO/workspace logic is untouched either way.
    """
    try:
        return (DIST_DIR / f"{page}.html").read_text(encoding="utf-8")
    except OSError:
        return fallback

