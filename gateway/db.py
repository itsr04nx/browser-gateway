"""SQLite connection helpers, schema initialization, and query/execute wrappers."""
from __future__ import annotations

from typing import Dict
from typing import Optional
import asyncio
import docker
import os
import sqlite3
import time

from .config import DB_PATH, DEFAULT_GOTOS

_client: Optional[docker.DockerClient] = None


_locks: Dict[str, asyncio.Lock] = {}


class CapacityError(RuntimeError):
    pass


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
