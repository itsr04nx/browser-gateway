"""MyApps workspace share tokens, Selkies token sync, email delivery, and reaper."""
from __future__ import annotations

from docker.errors import NotFound
from email.message import EmailMessage
from email.utils import formataddr
from typing import Dict
from typing import Optional
import asyncio
import base64
import datetime
import hashlib
import hmac
import smtplib
import ssl
import time

from . import state
from .config import BROWSER_NET, SELKIES_PORT, SHARE_BASE_DOMAIN, SHARE_SECRET, SHARE_TAKEOVER_WINDOW, SHARE_TOKEN_SYNC_TTL, SMTP_FROM, SMTP_FROM_NAME, SMTP_HOST, SMTP_PASSWORD, SMTP_PORT, SMTP_REPLY_TO, SMTP_USER, log
from .db import execute, query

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
    from .sessions import container_ip_on
    from .sessions import dc
    from .sessions import lock_for
    assert state.http is not None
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
            resp = await state.http.post(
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
