"""Posture de sécurité : tâches envoyées aux agents, benchmarks de durcissement et patch management.

Les contrôles en échec et les correctifs manquants deviennent des alertes. Contrairement
aux alertes de détection, elles sont « à état » : une alerte reste ouverte tant que le
problème est présent et se clôture automatiquement au scan suivant s'il a été corrigé.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from .db import Database

TASK_TYPES = {"benchmark": "Benchmark de sécurité", "patch_scan": "Scan des correctifs"}
TASK_TIMEOUT = timedelta(minutes=20)
WEIGHTS = {"critical": 10, "high": 5, "medium": 3, "low": 1}
PATCH_MITRE = ["T1203", "T1068", "T1190"]
OPEN = ("new", "investigating")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def score(checks: List[Dict[str, Any]]) -> Optional[float]:
    """Score pondéré par la sévérité, sur les contrôles conclusifs (pass/fail)."""
    total = sum(WEIGHTS.get(c["severity"], 1) for c in checks if c["status"] in ("pass", "fail"))
    ok = sum(WEIGHTS.get(c["severity"], 1) for c in checks if c["status"] == "pass")
    return round(100 * ok / total, 1) if total else None


class PostureService:
    def __init__(self, db: Database, ai_enabled: bool = True) -> None:
        self.db = db
        self.ai_enabled = ai_enabled

    # ------------------------------------------------------------ tâches
    def create_task(self, agent_id: str, task_type: str) -> Dict[str, Any]:
        if task_type not in TASK_TYPES:
            raise ValueError("type de tâche inconnu")
        self.expire_stale()
        pending = self.db.one("SELECT * FROM tasks WHERE agent_id=? AND type=? AND status IN ('queued','sent')",
                              (agent_id, task_type))
        if pending:
            return pending  # pas de doublon : la tâche déjà en cours fait foi
        with self.db.tx() as c:
            cur = c.execute("INSERT INTO tasks(agent_id, type, params, created_at) VALUES(?,?,?,?)",
                            (agent_id, task_type, "{}", now()))
        return self.db.one("SELECT * FROM tasks WHERE id=?", (cur.lastrowid,))

    def expire_stale(self) -> None:
        limit = (datetime.now(timezone.utc) - TASK_TIMEOUT).isoformat()
        with self.db.tx() as c:
            c.execute("UPDATE tasks SET status='expired', error='aucun résultat de l''agent dans le délai' "
                      "WHERE status IN ('queued','sent') AND created_at<?", (limit,))

    def claim_tasks(self, agent_id: str) -> List[Dict[str, Any]]:
        """Appelé par l'agent : renvoie ses tâches en attente et les marque comme envoyées."""
        self.expire_stale()
        tasks = self.db.query("SELECT id, type, params FROM tasks WHERE agent_id=? AND status='queued' ORDER BY id", (agent_id,))
        if tasks:
            with self.db.tx() as c:
                c.executemany("UPDATE tasks SET status='sent', sent_at=? WHERE id=?", [(now(), t["id"]) for t in tasks])
        return tasks

    def complete_task(self, task_id: int, agent_id: str, status: str, result: Optional[Dict[str, Any]],
                      error: Optional[str]) -> Dict[str, Any]:
        task = self.db.one("SELECT * FROM tasks WHERE id=?", (task_id,))
        if not task or task["agent_id"] != agent_id:
            raise LookupError("tâche inconnue pour cet agent")
        if task["status"] != "sent":
            raise ValueError(f"tâche dans l'état {task['status']}")
        with self.db.tx() as c:
            c.execute("UPDATE tasks SET status=?, done_at=?, result=?, error=? WHERE id=?",
                      (status, now(), json.dumps(result) if result else None, error, task_id))
        if status == "done" and result:
            host = self.db.one("SELECT hostname FROM hosts WHERE agent_id=?", (agent_id,)) or {}
            if task["type"] == "benchmark":
                self.store_benchmark(task_id, agent_id, host.get("hostname"), result)
            elif task["type"] == "patch_scan":
                self.store_patch_scan(task_id, agent_id, host.get("hostname"), result)
        return {"id": task_id, "status": status}

    # ------------------------------------------------------------ alertes à état
    def _sync_alerts(self, agent_id: str, hostname: Optional[str], prefix: str,
                     findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """Ouvre/met à jour une alerte par constat ; clôt celles dont le constat a disparu."""
        ts, opened, updated = now(), 0, 0
        keys: Set[str] = set()
        with self.db.tx() as c:
            for f in findings:
                key = f"{prefix}|{agent_id}|{f['key']}"
                keys.add(key)
                existing = c.execute("SELECT id FROM alerts WHERE dedup_key=? AND status IN (?,?)", (key, *OPEN)).fetchone()
                if existing:
                    c.execute("UPDATE alerts SET last_seen=?, count=count+1, description=?, level=? WHERE id=?",
                              (ts, f["description"], f["level"], existing["id"]))
                    updated += 1
                else:
                    c.execute(
                        """INSERT INTO alerts(created_at, last_seen, source, rule_id, title, description, level, mitre,
                             agent_id, hostname, event_ids, dedup_key, ai_status)
                           VALUES(?,?,?,?,?,?,?,?,?,?,'[]',?,'skipped')""",
                        (ts, ts, f["source"], f["rule_id"], f["title"], f["description"], f["level"],
                         json.dumps(f.get("mitre", [])), agent_id, hostname, key))
                    opened += 1
            stale = c.execute("SELECT id, dedup_key FROM alerts WHERE agent_id=? AND dedup_key LIKE ? AND status IN (?,?)",
                              (agent_id, f"{prefix}|{agent_id}|%", *OPEN)).fetchall()
            closed = 0
            for row in stale:
                if row["dedup_key"] not in keys:
                    c.execute("UPDATE alerts SET status='closed', last_seen=?, description=description || ? WHERE id=?",
                              (ts, f"\n\n✔ Résolu : constat absent du scan du {ts[:16].replace('T', ' ')} UTC.", row["id"]))
                    closed += 1
        return {"opened": opened, "updated": updated, "closed": closed}

    # ------------------------------------------------------------ benchmark
    def store_benchmark(self, task_id: int, agent_id: str, hostname: Optional[str], result: Dict[str, Any]) -> int:
        checks = result.get("checks", [])
        counts = {s: sum(1 for c in checks if c["status"] == s) for s in ("pass", "fail", "unknown")}
        with self.db.tx() as c:
            cur = c.execute(
                """INSERT INTO benchmarks(agent_id, task_id, created_at, name, score, passed, failed, unknown, checks, ai_status)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (agent_id, task_id, now(), result.get("benchmark"), score(checks), counts["pass"], counts["fail"],
                 counts["unknown"], json.dumps(checks, ensure_ascii=False), "pending" if self.ai_enabled else "skipped"))
        findings = [{
            "key": ch["id"], "source": "benchmark", "rule_id": f"bench-{ch['id']}",
            "title": f"Durcissement : {ch['title']}", "level": ch["severity"], "mitre": ch.get("mitre", []),
            "description": f"Contrôle en échec ({ch.get('reference') or 'baseline'}). Constat : {ch['evidence']}\n"
                           f"Remédiation : {ch['remediation']}",
        } for ch in checks if ch["status"] == "fail"]
        self._sync_alerts(agent_id, hostname, "bench", findings)
        return cur.lastrowid

    # ------------------------------------------------------------ correctifs
    def store_patch_scan(self, task_id: int, agent_id: str, hostname: Optional[str], result: Dict[str, Any]) -> int:
        items = result.get("items", [])
        sec = [i for i in items if i["security"]]
        with self.db.tx() as c:
            cur = c.execute(
                """INSERT INTO patch_scans(agent_id, task_id, created_at, os_version, sources, items, security_count, total_count)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (agent_id, task_id, now(), result.get("os_version"), json.dumps(result.get("sources", []), ensure_ascii=False),
                 json.dumps(items, ensure_ascii=False), len(sec), len(items)))
        self._sync_alerts(agent_id, hostname, "patch", patch_findings(items))
        if self.ai_enabled:  # la synthèse du dernier benchmark intègre désormais ce scan
            with self.db.tx() as c:
                c.execute("UPDATE benchmarks SET ai_status='pending' WHERE id=(SELECT MAX(id) FROM benchmarks WHERE agent_id=?) "
                          "AND ai_status IN ('done','error')", (agent_id,))
        return cur.lastrowid


def _restart(i: Dict[str, Any]) -> str:
    return " (redémarrage requis)" if i.get("restart") else ""


def patch_findings(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Regroupe les correctifs en alertes lisibles : une par correctif OS/navigateur, une agrégée pour le reste."""
    out: List[Dict[str, Any]] = []
    for i in items:
        if i["kind"] in ("os_security", "browser"):
            out.append({
                "key": f"{i['source']}:{i['name']}", "source": "patch", "rule_id": f"patch-{i['kind']}",
                "title": f"Correctif manquant : {i['name']} {i['available']}".strip(), "level": i["severity"],
                "mitre": PATCH_MITRE,
                "description": f"Version installée : {i['installed'] or 'n/a'} → disponible : {i['available']}{_restart(i)}. "
                               f"Source : {i['source']}. Les correctifs {'système' if i['kind'] == 'os_security' else 'du navigateur'} "
                               "comblent souvent des vulnérabilités activement exploitées.",
            })
    sec = [i for i in items if i["kind"] == "security"]
    if sec:
        order = list(WEIGHTS)  # du plus grave au moins grave
        level = min((i["severity"] for i in sec), key=lambda s: order.index(s) if s in order else len(order))
        names = ", ".join(i["name"] for i in sec[:12]) + ("…" if len(sec) > 12 else "")
        out.append({"key": "security-batch", "source": "patch", "rule_id": "patch-security",
                    "title": f"{len(sec)} correctif(s) de sécurité en attente", "level": level,
                    "mitre": PATCH_MITRE, "description": f"Paquets concernés : {names}"})
    apps = [i for i in items if i["kind"] == "app"]
    if apps:
        names = ", ".join(f"{i['name']} {i['installed']}→{i['available']}" for i in apps[:12]) + ("…" if len(apps) > 12 else "")
        out.append({"key": "apps-batch", "source": "patch", "rule_id": "patch-apps",
                    "title": f"{len(apps)} logiciel(s) tiers en retard de version", "level": "low",
                    "mitre": PATCH_MITRE, "description": f"À mettre à jour : {names}"})
    return out
