#!/usr/bin/env python3
"""Agent EDR : collecte la télémétrie de la machine et l'envoie à la console.

Usage :
    python -m agent.edr_agent --console http://127.0.0.1:8000 --token <EDR_TOKEN>

Les événements non envoyés (console injoignable) sont mis en file dans un spool
JSONL local et renvoyés dès que la console répond de nouveau.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from .collectors import ALL
from .collectors.base import OS_NAME, make_event
from .tasks import ALLOWED_TASKS

AGENT_VERSION = "0.2.0"
STATE_DIR = Path(os.environ.get("EDR_STATE_DIR", Path.home() / ".ai-edr"))
SPOOL = STATE_DIR / "spool.jsonl"
MAX_SPOOL_EVENTS = 50_000
BATCH = 500

log = logging.getLogger("edr-agent")


def agent_id() -> str:
    """Identifiant stable de l'agent, persistant entre redémarrages."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    f = STATE_DIR / "agent_id"
    if not f.exists():
        f.write_text(str(uuid.uuid4()))
    return f.read_text().strip()


def host_info() -> Dict[str, Any]:
    return {
        "agent_id": agent_id(),
        "hostname": socket.gethostname(),
        "os": OS_NAME,
        "os_version": platform.platform(),
        "agent_version": AGENT_VERSION,
    }


class Sender:
    def __init__(self, console: str, token: str) -> None:
        self.base = console.rstrip("/")
        self.url = self.base + "/api/v1/ingest"
        self.token = token
        self.host = host_info()

    def _post(self, events: List[Dict[str, Any]]) -> None:
        body = json.dumps({"host": self.host, "events": events}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
        })
        with urllib.request.urlopen(req, timeout=15) as r:
            if r.status >= 300:
                raise urllib.error.HTTPError(self.url, r.status, "ingest failed", r.headers, None)

    def _request(self, path: str, payload: Optional[Dict[str, Any]] = None) -> Any:
        body = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=body, method="POST" if body else "GET", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read() or b"null")

    def fetch_tasks(self) -> List[Dict[str, Any]]:
        """Mode pull : l'agent demande son travail, la console ne se connecte jamais à lui."""
        try:
            return self._request(f"/api/v1/tasks?agent_id={self.host['agent_id']}") or []
        except (urllib.error.URLError, OSError, ValueError):
            return []

    def post_result(self, task_id: int, status: str, result: Optional[Dict[str, Any]], error: Optional[str]) -> None:
        payload = {"agent_id": self.host["agent_id"], "status": status, "result": result, "error": error}
        for attempt in range(5):
            try:
                self._request(f"/api/v1/tasks/{task_id}/result", payload)
                return
            except (urllib.error.URLError, OSError) as exc:
                log.warning("Envoi du résultat de la tâche %s impossible (%s), nouvel essai", task_id, exc)
                time.sleep(5 * (attempt + 1))

    def _spool(self, events: List[Dict[str, Any]]) -> None:
        with SPOOL.open("a") as f:
            for e in events:
                f.write(json.dumps(e) + "\n")
        # borne la taille du spool : on garde les événements les plus récents
        lines = SPOOL.read_text().splitlines()
        if len(lines) > MAX_SPOOL_EVENTS:
            SPOOL.write_text("\n".join(lines[-MAX_SPOOL_EVENTS:]) + "\n")

    def _drain_spool(self) -> List[Dict[str, Any]]:
        if not SPOOL.exists():
            return []
        events = [json.loads(l) for l in SPOOL.read_text().splitlines() if l.strip()]
        SPOOL.unlink()
        return events

    def send(self, events: List[Dict[str, Any]]) -> None:
        pending = self._drain_spool() + events
        for i in range(0, len(pending), BATCH):
            chunk = pending[i:i + BATCH]
            try:
                self._post(chunk)
            except (urllib.error.URLError, OSError) as exc:
                log.warning("Console injoignable (%s) : %d événements mis en file", exc, len(pending) - i)
                self._spool(pending[i:])
                return
        if pending:
            log.info("%d événements envoyés", len(pending))


class TaskRunner:
    """Exécute les tâches de la liste blanche une par une, dans un fil séparé."""

    def __init__(self, sender: Sender) -> None:
        self.sender = sender
        self.busy = threading.Lock()

    def submit(self, task: Dict[str, Any]) -> None:
        threading.Thread(target=self._run, args=(task,), name=f"task-{task['id']}", daemon=True).start()

    def _run(self, task: Dict[str, Any]) -> None:
        with self.busy:
            fn = ALLOWED_TASKS.get(task.get("type"))
            if fn is None:  # jamais d'exécution hors liste blanche
                log.warning("Tâche %s refusée : type « %s » non autorisé", task.get("id"), task.get("type"))
                self.sender.post_result(task["id"], "rejected", None, "type de tâche non autorisé par l'agent")
                return
            log.info("Tâche %s : %s", task["id"], task["type"])
            started = time.time()
            try:
                result = fn(task.get("params") or {})
                result["duration_s"] = round(time.time() - started, 1)
                self.sender.post_result(task["id"], "done", result, None)
                log.info("Tâche %s terminée en %.0f s", task["id"], time.time() - started)
            except Exception as exc:  # noqa: BLE001
                log.exception("Tâche %s en échec", task["id"])
                self.sender.post_result(task["id"], "error", None, str(exc))


def main() -> None:
    ap = argparse.ArgumentParser(description="Agent EDR")
    ap.add_argument("--console", default=os.environ.get("EDR_CONSOLE", "http://127.0.0.1:8000"))
    ap.add_argument("--token", default=os.environ.get("EDR_TOKEN"))
    ap.add_argument("--interval", type=int, default=int(os.environ.get("EDR_INTERVAL", "5")))
    ap.add_argument("--heartbeat", type=int, default=60, help="secondes entre deux heartbeats")
    args = ap.parse_args()
    if not args.token:
        ap.error("token manquant : --token ou variable EDR_TOKEN")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    sender = Sender(args.console, args.token)
    collectors = []
    for cls in ALL:
        c = cls(interval=args.interval) if cls.__name__ == "AuthCollector" else cls()
        if c.supported():
            collectors.append(c)
        else:
            log.info("Collecteur %s non disponible sur cet OS (ou droits insuffisants)", c.name)
    log.info("Agent %s démarré sur %s (%s) avec %s", sender.host["agent_id"][:8], sender.host["hostname"],
             OS_NAME, ", ".join(c.name for c in collectors))

    sender.send([make_event("agent", "agent_started", {"collectors": [c.name for c in collectors],
                                                       "tasks": sorted(ALLOWED_TASKS)})])
    runner = TaskRunner(sender)
    last_hb = time.time()
    while True:
        started = time.time()
        for task in sender.fetch_tasks():
            runner.submit(task)
        events: List[Dict[str, Any]] = []
        for c in collectors:
            try:
                events.extend(c.collect())
            except Exception:  # un collecteur défaillant ne doit pas tuer l'agent
                log.exception("Erreur dans le collecteur %s", c.name)
        if time.time() - last_hb >= args.heartbeat:
            events.append(make_event("agent", "heartbeat", {}))
            last_hb = time.time()
        if events:
            sender.send(events)
        time.sleep(max(0.5, args.interval - (time.time() - started)))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
