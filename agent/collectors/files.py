"""Surveillance d'intégrité de fichiers sensibles (FIM) par empreinte SHA-256."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from .base import OS_NAME, Collector, make_event

HOME = Path.home()

WATCHED: Dict[str, List[str]] = {
    "common": [
        str(HOME / ".ssh" / "authorized_keys"),
        str(HOME / ".ssh" / "config"),
    ],
    "macos": [
        "/etc/hosts", "/etc/sudoers", "/etc/pam.d/sudo", "/etc/ssh/sshd_config",
        str(HOME / ".zshrc"), str(HOME / ".zprofile"), str(HOME / ".bash_profile"),
    ],
    "linux": [
        "/etc/hosts", "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab",
        "/etc/ssh/sshd_config", "/etc/ld.so.preload", "/root/.ssh/authorized_keys",
        str(HOME / ".bashrc"), str(HOME / ".profile"),
    ],
    "windows": [
        r"C:\Windows\System32\drivers\etc\hosts",
    ],
}


def _digest(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except (OSError, PermissionError):
        return None


class FileIntegrityCollector(Collector):
    name = "file_integrity"

    def __init__(self, extra_paths: Optional[List[str]] = None) -> None:
        super().__init__()
        self.paths = WATCHED["common"] + WATCHED.get(OS_NAME, []) + (extra_paths or [])
        self.state: Dict[str, Optional[str]] = {}

    def baseline(self) -> None:
        self.state = {p: _digest(p) for p in self.paths}

    def poll(self) -> List[Dict[str, Any]]:
        events = []
        for path in self.paths:
            new = _digest(path)
            old = self.state.get(path)
            if new == old:
                continue
            if old is None and new is not None:
                action = "file_created"
            elif new is None and os.path.exists(path):
                continue  # devenu illisible : on ne conclut rien
            elif new is None:
                action = "file_deleted"
            else:
                action = "file_modified"
            events.append(make_event("file", action, {
                "path": path, "sha256_before": old, "sha256_after": new,
            }))
            self.state[path] = new
        return events
