"""Docker session lifecycle, IP allocation, Squid ACLs, idle reaper, and sandbox ports."""
from __future__ import annotations

from docker.errors import APIError
from docker.errors import NotFound
from docker.types import Mount
from typing import Dict
from typing import Optional
import asyncio
import docker
import json
import os
import re
import time

from . import state
from .config import BROWSER_NET, DOCKER_HOST, EXTRA_HOSTS, FF_IMAGE, GATEWAY_IP, IDLE_PAUSE_MINUTES, IDLE_STOP_MINUTES, INTERNAL_NET, MAIL_IP, MAX_SESSIONS, NGINX_IP, PROFILES_DIR, SELKIES_PORT, SQUID_CONTAINER, SQUID_USERS_DIR, TZ, WORKSPACE_IDENTITY_INIT, WORKSPACE_IDENTITY_LABEL, log
from .db import CapacityError, _client, _locks, execute, query
from .shares import master_token, share_reaper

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
            # Default shared Antigravity CLI path for opencode-agy-auth; users with
            # a writable ~/.gemini/bin/agy keep preferring it via /etc/profile.d.
            "OPENCODE_AGY_PATH": "/usr/local/bin/agy",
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
            # Shared Colab MCP (Python 3.15 + venv) and Antigravity CLI binary
            # (binary only; no shared tokens). Config is merged in workspace-identity-init.sh.
            "/opt/colab-mcp": {"bind": "/opt/colab-mcp", "mode": "ro"},
            "/opt/colab-mcp/colab-mcp-wrapper": {"bind": "/usr/local/bin/colab-mcp", "mode": "ro"},
            "/opt/agy/agy": {"bind": "/usr/local/bin/agy", "mode": "ro"},
        },
        mounts=[
            Mount(target=f"/home/{user}", source=f"{name}-config", type="volume", read_only=False),
        ],
        # Performance: BBR congestion control for the streaming netns + tmpfs
        # scratch space so the browser and encoder never block on disk I/O.
        sysctls={"net.ipv4.tcp_congestion_control": "bbr"},
        # `exec` is required so Bun/OpenCode can dlopen extracted OpenTUI .so libs from /tmp.
        tmpfs={"/tmp": "size=512m,mode=1777,exec"},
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
    for required_mount in ("/usr/local/bin/colab-mcp", "/usr/local/bin/agy"):
        if required_mount not in mount_targets:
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
    from .routes_admin import render_policy_ips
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
    assert state.http is not None
    while time.time() < deadline:
        try:
            response = await state.http.get(f"http://{ip}:{SELKIES_PORT}/", timeout=3)
            if response.status_code == 200:
                return True
        except Exception:
            pass
        await asyncio.sleep(1)
    return False


async def ensure_session(user: str, groups: str = "admins,apps-all,ai-dev-core,browser", authelia_cookie: str = "") -> str:
    from .identity import is_disabled
    from .identity import lldap_user_exists
    from .identity import no_selkies_workspace
    from .routes_admin import render_policy_ips
    name = f"ff-{user}"
    async with lock_for(user):
        if is_disabled(user):
            raise PermissionError(f"{user} is disabled")
        if not lldap_user_exists(user):
            raise PermissionError(f"{user} no longer exists in LLDAP")
        if no_selkies_workspace(user, groups):
            raise PermissionError(
                f"{user} is in a no-selkies-workspace group; "
                "service and agent accounts do not get Selkies workspaces"
            )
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
    from .routes_admin import render_policy_ips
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
