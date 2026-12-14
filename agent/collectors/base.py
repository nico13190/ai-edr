"""Socle commun des collecteurs : format d'événement et utilitaires."""
from __future__ import annotations

import hashlib
import platform
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

OS_NAME = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(
    platform.system(), platform.system().lower()
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_event(category: str, action: str, data: Dict[str, Any]) -> Dict[str, Any]:
    """Construit un événement normalisé (schéma inspiré d'Elastic ECS, simplifié).

    Le bloc `host` est ajouté par l'agent au moment de l'envoi.
    """
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": now_iso(),
        "category": category,  # process | network | file | persistence | auth | agent
        "action": action,  # ex. process_start, connection_opened, file_modified
        "data": data,
    }


_hash_cache: Dict[str, Optional[str]] = {}


def sha256_file(path: Optional[str], max_bytes: int = 50 * 1024 * 1024) -> Optional[str]:
    """SHA-256 d'un fichier (mis en cache par chemin). None si illisible ou trop gros."""
    if not path:
        return None
    if path in _hash_cache:
        return _hash_cache[path]
    digest: Optional[str] = None
    try:
        h = hashlib.sha256()
        read = 0
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                read += len(chunk)
                if read > max_bytes:
                    break
                h.update(chunk)
            else:
                digest = h.hexdigest()
    except OSError:
        digest = None
    _hash_cache[path] = digest
    return digest


class Collector:
    """Un collecteur est interrogé périodiquement et renvoie les nouveaux événements.

    Au premier passage (`baseline`), il mémorise l'état courant sans rien émettre,
    pour ne pas inonder la console avec l'existant.
    """

    name = "base"

    def __init__(self) -> None:
        self._baselined = False

    def supported(self) -> bool:
        return True

    def baseline(self) -> None:
        pass

    def poll(self) -> List[Dict[str, Any]]:
        raise NotImplementedError

    def collect(self) -> List[Dict[str, Any]]:
        if not self._baselined:
            self.baseline()
            self._baselined = True
            return []
        return self.poll()
