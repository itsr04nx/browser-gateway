"""Identity & Security inspector (/whoami, /api/whoami, /whoami/avatar)."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from fastapi.responses import HTMLResponse
from fastapi.responses import JSONResponse
from fastapi.responses import RedirectResponse
from typing import Optional
import datetime
import html
import json
import os
import re
import sqlite3
import struct
import urllib.parse

from .config import LLDAP_DB_PATH, NGINX_IP, PROFILES_DIR, SQUID_USERS_DIR
from .db import query
from .sessions import sanitize
from .identity import request_identity

router = APIRouter()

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


@router.get("/whoami/avatar")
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


@router.get("/api/whoami")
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


@router.get("/whoami", response_class=HTMLResponse)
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
