"""Ingestion des événements, détection et création/déduplication des alertes."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from .db import Database
from .detection import LEVELS, Detection, DetectionEngine


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class IngestService:
    def __init__(self, db: Database, engine: DetectionEngine, dedup_minutes: int = 10, ai_min_level: str = "low") -> None:
        self.db = db
        self.engine = engine
        self.dedup = timedelta(minutes=dedup_minutes)
        self.ai_min_rank = LEVELS.index(ai_min_level) if ai_min_level in LEVELS else 0

    def upsert_host(self, host: Dict[str, Any]) -> None:
        ts = now_iso()
        with self.db.tx() as c:
            c.execute(
                """INSERT INTO hosts(agent_id, hostname, os, os_version, agent_version, first_seen, last_seen)
                   VALUES(?,?,?,?,?,?,?)
                   ON CONFLICT(agent_id) DO UPDATE SET hostname=excluded.hostname, os=excluded.os,
                     os_version=excluded.os_version, agent_version=excluded.agent_version, last_seen=excluded.last_seen""",
                (host["agent_id"], host.get("hostname"), host.get("os"), host.get("os_version"),
                 host.get("agent_version"), ts, ts),
            )

    def ingest(self, host: Dict[str, Any], events: List[Dict[str, Any]]) -> Dict[str, int]:
        self.upsert_host(host)
        received = now_iso()
        stored: List[Dict[str, Any]] = []
        with self.db.tx() as c:
            for e in events:
                enriched = {**e, "agent_id": host["agent_id"], "hostname": host.get("hostname"), "os": host.get("os")}
                cur = c.execute(
                    """INSERT OR IGNORE INTO events(event_id, agent_id, hostname, os, timestamp, received_at, category, action, data)
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    (e["event_id"], host["agent_id"], host.get("hostname"), host.get("os"), e["timestamp"],
                     received, e["category"], e["action"], json.dumps(e.get("data", {}))),
                )
                if cur.rowcount:  # ignore les doublons (renvois du spool)
                    stored.append(enriched)

        alerts = 0
        for e in stored:
            for d in self.engine.evaluate(e):
                self.raise_alert(d, e)
                alerts += 1
        return {"received": len(events), "stored": len(stored), "detections": alerts}

    def raise_alert(self, d: Detection, event: Dict[str, Any]) -> int:
        """Crée une alerte, ou incrémente une alerte identique récente (même règle, même hôte)."""
        dedup_key = f"{d.rule.id}|{event['agent_id']}|{d.group}"
        ts = now_iso()
        since = (datetime.now(timezone.utc) - self.dedup).isoformat()
        with self.db.tx() as c:
            existing = c.execute(
                "SELECT id, event_ids FROM alerts WHERE dedup_key=? AND last_seen>=? AND status IN ('new','investigating') ORDER BY id DESC LIMIT 1",
                (dedup_key, since),
            ).fetchone()
            if existing:
                ids = json.loads(existing["event_ids"])[-50:] + d.event_ids
                c.execute("UPDATE alerts SET count=count+1, last_seen=?, event_ids=? WHERE id=?",
                          (ts, json.dumps(ids[-60:]), existing["id"]))
                return existing["id"]
            ai_status = "pending" if LEVELS.index(d.rule.level) >= self.ai_min_rank else "skipped"
            cur = c.execute(
                """INSERT INTO alerts(created_at, last_seen, source, rule_id, title, description, level, mitre,
                     agent_id, hostname, event_ids, dedup_key, ai_status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, ts, "rule", d.rule.id, d.rule.title, d.rule.description, d.rule.level,
                 json.dumps(d.rule.mitre), event["agent_id"], event.get("hostname"),
                 json.dumps(d.event_ids), dedup_key, ai_status),
            )
            return cur.lastrowid
