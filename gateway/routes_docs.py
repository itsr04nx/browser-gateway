"""Firm Documentation browser (/docs, /api/docs*), Markdown renderer, search & fetch."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.responses import PlainTextResponse
from typing import Any
from typing import Dict
import datetime
import html
import os
import re
import urllib.parse

from . import state
from .db import query

router = APIRouter()

DOCS_ROOT = os.path.realpath(os.getenv("DOCS_ROOT", "/docs"))


def _safe_doc_path(rel_path: str) -> str:
    rel = (rel_path or "").strip().lstrip("/")
    target = os.path.realpath(os.path.join(DOCS_ROOT, rel))
    if target != DOCS_ROOT and not target.startswith(DOCS_ROOT + os.sep):
        raise HTTPException(status_code=400, detail="Invalid documentation path")
    if "/.git" in target or os.path.basename(target) == ".git":
        raise HTTPException(status_code=403, detail="Access denied")
    return target


@router.get("/api/docs")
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


@router.get("/api/docs/tree")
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


@router.get("/api/docs/read")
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


@router.get("/api/docs/search")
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


@router.get("/api/search")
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
        resp = await state.http.post(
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


@router.post("/api/search")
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
        resp = await state.http.post(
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


@router.get("/api/fetch")
async def internal_web_fetch_get(request: Request, url: str = ""):
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Valid http/https 'url' required")
    try:
        resp = await state.http.post(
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


@router.post("/api/fetch")
async def internal_web_fetch_post(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    u = str(body.get("url") or "").strip()
    if not u.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Valid http/https 'url' required")
    try:
        resp = await state.http.post(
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
    from .routes_whoami import _load_runui_css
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


@router.get("/docs", response_class=HTMLResponse)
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
