"""Transactional SQLite (WAL) persistence for active topology, port aliases, and command history.

Safeguards:
- Only quarantines the DB on genuine SQLite corruption (`SQLITE_CORRUPT` / `SQLITE_NOTADB`),
  NEVER on transient lock/busy errors (`SQLITE_BUSY` / `SQLITE_LOCKED` -> retries with backoff).
- Stores `port_aliases` in a dedicated relational table so concurrent MCP processes never clobber
  each other's alias edits via whole-blob overwrites.
- Performs O(1) append-only inserts for command history.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any

MAX_HISTORY_ROWS = 5000

SQLITE_BUSY = 5
SQLITE_LOCKED = 6
SQLITE_CORRUPT = 11
SQLITE_NOTADB = 26


def default_state_dir() -> Path:
    """Resolve the state storage directory (`ENSP_MCP_STATE_DIR` or `~/.ensp_mcp`)."""
    env_dir = os.environ.get("ENSP_MCP_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".ensp_mcp").resolve()


def _is_corruption_error(exc: sqlite3.Error) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if code in (SQLITE_CORRUPT, SQLITE_NOTADB):
        return True
    msg = str(exc).lower()
    return any(
        needle in msg
        for needle in (
            "file is not a database",
            "database disk image is malformed",
            "malformed database schema",
        )
    )


def _is_busy_error(exc: sqlite3.Error) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if code in (SQLITE_BUSY, SQLITE_LOCKED):
        return True
    msg = str(exc).lower()
    return "database is locked" in msg or "database table is locked" in msg


class StateStore:
    """SQLite-backed state store for active topology, per-row port aliases, and command history."""

    def __init__(self, state_dir: str | Path | None = None) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve() if state_dir else default_state_dir()
        self.db_path = self.state_dir / "state.db"
        self.last_error: str | None = None
        self._init_db()

    def _connect(self, *, enable_wal: bool = False) -> sqlite3.Connection:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            if enable_wal:
                conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.row_factory = sqlite3.Row
        except Exception:
            conn.close()
            raise
        return conn

    def _quarantine_corrupt_db(self) -> None:
        ts = int(time.time())
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.exists():
                try:
                    p.replace(Path(f"{p}.corrupt.{ts}"))
                except Exception:
                    pass

    def _init_db(self) -> None:
        quarantined = False
        for attempt in range(3):
            try:
                with closing(self._connect(enable_wal=True)) as conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS kv_state (
                            key TEXT PRIMARY KEY,
                            value TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS port_aliases (
                            name_lower TEXT PRIMARY KEY,
                            name TEXT NOT NULL,
                            host TEXT NOT NULL,
                            port INTEGER NOT NULL,
                            note TEXT NOT NULL DEFAULT ''
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS command_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            seq INTEGER NOT NULL,
                            timestamp TEXT NOT NULL,
                            device TEXT NOT NULL,
                            sysname TEXT NOT NULL,
                            host TEXT NOT NULL,
                            port INTEGER NOT NULL,
                            mode TEXT NOT NULL,
                            command TEXT NOT NULL,
                            prompt_before TEXT NOT NULL DEFAULT '',
                            prompt_after TEXT NOT NULL DEFAULT '',
                            view_after TEXT NOT NULL DEFAULT 'unknown',
                            completed INTEGER NOT NULL DEFAULT 1,
                            has_error INTEGER NOT NULL DEFAULT 0,
                            redacted INTEGER NOT NULL DEFAULT 0,
                            error_lines TEXT NOT NULL DEFAULT '[]'
                        )
                        """
                    )
                    # One-time migration from legacy kv_state['port_aliases'] JSON if present
                    row = conn.execute(
                        "SELECT value FROM kv_state WHERE key = 'port_aliases'"
                    ).fetchone()
                    if row is not None:
                        try:
                            legacy = json.loads(row["value"])
                            if isinstance(legacy, list):
                                for item in legacy:
                                    if isinstance(item, dict) and item.get("name"):
                                        name = str(item["name"]).strip()
                                        port = int(item.get("port", 0))
                                        if name and 1 <= port <= 65535:
                                            conn.execute(
                                                """
                                                INSERT OR IGNORE INTO port_aliases
                                                (name_lower, name, host, port, note)
                                                VALUES (?, ?, ?, ?, ?)
                                                """,
                                                (
                                                    name.lower(),
                                                    name,
                                                    str(item.get("host", "127.0.0.1")),
                                                    port,
                                                    str(item.get("note", "")),
                                                ),
                                            )
                        except Exception:
                            pass
                        conn.execute("DELETE FROM kv_state WHERE key = 'port_aliases'")
                    conn.commit()
                self.last_error = None
                return
            except sqlite3.Error as exc:
                self.last_error = f"SQLite init failed: {exc}"
                print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)
                if _is_corruption_error(exc) and not quarantined:
                    quarantined = True
                    self._quarantine_corrupt_db()
                    continue
                if _is_busy_error(exc) and attempt < 2:
                    time.sleep(0.15 * (attempt + 1))
                    continue
                return
            except OSError as exc:
                self.last_error = f"State directory unavailable: {exc}"
                print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)
                return

    def load_state(self) -> dict[str, Any]:
        default: dict[str, Any] = {"active_topo_path": None, "port_aliases": []}
        try:
            with closing(self._connect()) as conn:
                kv_row = conn.execute(
                    "SELECT value FROM kv_state WHERE key = 'active_topo_path'"
                ).fetchone()
                alias_rows = conn.execute(
                    "SELECT name, host, port, note FROM port_aliases ORDER BY name_lower ASC"
                ).fetchall()
            topo_path = json.loads(kv_row["value"]) if kv_row is not None else None
            aliases = [
                {
                    "name": r["name"],
                    "host": r["host"],
                    "port": int(r["port"]),
                    "note": r["note"],
                }
                for r in alias_rows
            ]
            return {
                "active_topo_path": topo_path if isinstance(topo_path, str) else None,
                "port_aliases": aliases,
            }
        except Exception as exc:
            self.last_error = f"Failed to load state: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)
            return default

    def save_active_topo(self, active_topo_path: str | None) -> None:
        try:
            with closing(self._connect()) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO kv_state (key, value) VALUES (?, ?)",
                    ("active_topo_path", json.dumps(active_topo_path, ensure_ascii=False)),
                )
                conn.commit()
            self.last_error = None
        except Exception as exc:
            self.last_error = f"Failed to persist active topology: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)

    def upsert_alias(self, entry: dict[str, Any]) -> None:
        """Atomically insert or update a single port alias row (safe for multi-process writes)."""
        try:
            name = str(entry["name"]).strip()
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO port_aliases (name_lower, name, host, port, note)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        name.lower(),
                        name,
                        str(entry.get("host", "127.0.0.1")),
                        int(entry["port"]),
                        str(entry.get("note", "")),
                    ),
                )
                conn.commit()
            self.last_error = None
        except Exception as exc:
            self.last_error = f"Failed to persist alias: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)

    def delete_alias(self, name: str) -> None:
        try:
            with closing(self._connect()) as conn:
                conn.execute("DELETE FROM port_aliases WHERE name_lower = ?", (name.strip().lower(),))
                conn.commit()
            self.last_error = None
        except Exception as exc:
            self.last_error = f"Failed to delete alias: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)

    def clear_aliases(self) -> None:
        try:
            with closing(self._connect()) as conn:
                conn.execute("DELETE FROM port_aliases")
                conn.commit()
            self.last_error = None
        except Exception as exc:
            self.last_error = f"Failed to clear aliases: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)

    def save_state(
        self,
        active_topo_path: str | None,
        port_aliases: list[dict[str, Any]],
    ) -> None:
        """Persist active topology and sync alias table transactionally."""
        try:
            with closing(self._connect()) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO kv_state (key, value) VALUES (?, ?)",
                    ("active_topo_path", json.dumps(active_topo_path, ensure_ascii=False)),
                )
                conn.execute("DELETE FROM port_aliases")
                for entry in port_aliases:
                    name = str(entry.get("name", "")).strip()
                    port = int(entry.get("port", 0))
                    if name and 1 <= port <= 65535:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO port_aliases (name_lower, name, host, port, note)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                name.lower(),
                                name,
                                str(entry.get("host", "127.0.0.1")),
                                port,
                                str(entry.get("note", "")),
                            ),
                        )
                conn.commit()
            self.last_error = None
        except Exception as exc:
            self.last_error = f"Failed to persist state: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)

    def append_history(self, entry: dict[str, Any]) -> None:
        """Append a single command history record in O(1) time inside a SQLite transaction."""
        try:
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO command_history (
                        seq, timestamp, device, sysname, host, port, mode, command,
                        prompt_before, prompt_after, view_after, completed, has_error,
                        redacted, error_lines
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int(entry.get("seq", 0)),
                        str(entry.get("timestamp", "")),
                        str(entry.get("device", "")),
                        str(entry.get("sysname", "")),
                        str(entry.get("host", "127.0.0.1")),
                        int(entry.get("port", 0)),
                        str(entry.get("mode", "exec")),
                        str(entry.get("command", "")),
                        str(entry.get("prompt_before", "")),
                        str(entry.get("prompt_after", "")),
                        str(entry.get("view_after", "unknown")),
                        1 if entry.get("completed", True) else 0,
                        1 if entry.get("has_error", False) else 0,
                        1 if entry.get("redacted", False) else 0,
                        json.dumps(entry.get("error_lines") or [], ensure_ascii=False),
                    ),
                )
                conn.execute(
                    """
                    DELETE FROM command_history
                    WHERE id <= (
                        SELECT id FROM command_history ORDER BY id DESC LIMIT 1 OFFSET ?
                    )
                    """,
                    (MAX_HISTORY_ROWS,),
                )
                conn.commit()
            self.last_error = None
        except Exception as exc:
            self.last_error = f"Failed to append command history: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)

    def load_history(self) -> list[dict[str, Any]]:
        try:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    """
                    SELECT * FROM (
                        SELECT * FROM command_history ORDER BY id DESC LIMIT ?
                    ) ORDER BY id ASC
                    """,
                    (MAX_HISTORY_ROWS,),
                ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                try:
                    err_lines = json.loads(r["error_lines"]) if r["error_lines"] else []
                except Exception:
                    err_lines = []
                out.append(
                    {
                        "seq": r["seq"],
                        "timestamp": r["timestamp"],
                        "device": r["device"],
                        "sysname": r["sysname"],
                        "host": r["host"],
                        "port": r["port"],
                        "mode": r["mode"],
                        "command": r["command"],
                        "prompt_before": r["prompt_before"],
                        "prompt_after": r["prompt_after"],
                        "view_after": r["view_after"],
                        "completed": bool(r["completed"]),
                        "has_error": bool(r["has_error"]),
                        "redacted": bool(r["redacted"]),
                        "error_lines": err_lines if isinstance(err_lines, list) else [],
                    }
                )
            return out
        except Exception as exc:
            self.last_error = f"Failed to load history: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)
            return []

    def clear_history(self, device: str | None = None) -> int:
        try:
            with closing(self._connect()) as conn:
                if not device:
                    cur = conn.execute("DELETE FROM command_history")
                else:
                    needle = device.strip().lower()
                    cur = conn.execute(
                        "DELETE FROM command_history WHERE LOWER(device) = ? OR LOWER(sysname) = ?",
                        (needle, needle),
                    )
                conn.commit()
                return cur.rowcount
        except Exception as exc:
            self.last_error = f"Failed to clear history: {exc}"
            print(f"[ensp-mcp] Warning: {self.last_error}", file=sys.stderr)
            return 0
