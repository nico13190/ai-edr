"""Stockage SQLite (mode WAL). Suffisant pour un lab ; remplaçable par Postgres/OpenSearch."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    agent_id TEXT PRIMARY KEY,
    hostname TEXT, os TEXT, os_version TEXT, agent_version TEXT,
    first_seen TEXT, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE,
    agent_id TEXT, hostname TEXT, os TEXT,
    timestamp TEXT, received_at TEXT,
    category TEXT, action TEXT,
    data TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_host_ts ON events(agent_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_cat ON events(category, action);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT, last_seen TEXT,
    source TEXT,                 -- rule | ai_hunt
    rule_id TEXT, title TEXT, description TEXT,
    level TEXT,                  -- low | medium | high | critical
    mitre TEXT,                  -- JSON list
    agent_id TEXT, hostname TEXT,
    event_ids TEXT,              -- JSON list
    dedup_key TEXT, count INTEGER DEFAULT 1,
    status TEXT DEFAULT 'new',   -- new | investigating | true_positive | false_positive | closed
    ai_status TEXT DEFAULT 'pending',  -- pending | running | done | error | skipped
    ai_verdict TEXT, ai_severity TEXT, ai_confidence REAL,
    ai_analysis TEXT, ai_model TEXT, ai_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key, last_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_ai ON alerts(ai_status);

CREATE TABLE IF NOT EXISTS hunts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT, agent_id TEXT, hostname TEXT,
    window_start TEXT, window_end TEXT,
    report TEXT, model TEXT, error TEXT
);

CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT, type TEXT, params TEXT,
    status TEXT DEFAULT 'queued',  -- queued | sent | done | error | rejected | expired
    created_at TEXT, sent_at TEXT, done_at TEXT,
    result TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS idx_tasks_agent ON tasks(agent_id, status);

CREATE TABLE IF NOT EXISTS benchmarks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT, task_id INTEGER, created_at TEXT,
    name TEXT, score REAL, passed INTEGER, failed INTEGER, unknown INTEGER,
    checks TEXT,
    ai_status TEXT DEFAULT 'pending', ai_summary TEXT, ai_model TEXT, ai_error TEXT
);

CREATE TABLE IF NOT EXISTS patch_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT, task_id INTEGER, created_at TEXT,
    os_version TEXT, sources TEXT, items TEXT,
    security_count INTEGER, total_count INTEGER
);
"""

JSON_COLS = {"data", "mitre", "event_ids", "ai_analysis", "report", "params", "result", "checks",
             "ai_summary", "sources", "items"}


class Database:
    def __init__(self, path: str) -> None:
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(SCHEMA)

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            try:
                yield self.conn
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    @staticmethod
    def row(r: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
        if r is None:
            return None
        d = dict(r)
        for k in JSON_COLS & d.keys():
            if d[k]:
                try:
                    d[k] = json.loads(d[k])
                except (TypeError, ValueError):
                    pass
        return d

    def query(self, sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
        with self.lock:
            return [self.row(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
        with self.lock:
            return self.row(self.conn.execute(sql, params).fetchone())
