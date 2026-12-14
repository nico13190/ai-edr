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
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List

from .collectors import ALL
from .collectors.base import OS_NAME, make_event

AGENT_VERSION = "0.1.0"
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
        self.url = console.rstrip("/") + "/api/v1/ingest"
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

    sender.send([make_event("agent", "agent_started", {"collectors": [c.name for c in collectors]})])
    last_hb = time.time()
    while True:
        started = time.time()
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
