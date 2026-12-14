"""Mécanismes de persistance : LaunchAgents (macOS), cron/systemd (Linux), clés Run (Windows)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List

from .base import OS_NAME, Collector, make_event

HOME = Path.home()

DIRS = {
    "macos": [
        str(HOME / "Library/LaunchAgents"), "/Library/LaunchAgents",
        "/Library/LaunchDaemons", "/Library/StartupItems",
    ],
    "linux": [
        "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/var/spool/cron/crontabs",
        "/etc/systemd/system", str(HOME / ".config/systemd/user"),
        str(HOME / ".config/autostart"), "/etc/init.d",
    ],
    "windows": [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
    ],
}

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
]


def _file_hash(path: str) -> str:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return "unreadable"


def _preview(path: str, limit: int = 600) -> str:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def _snapshot_dirs() -> Dict[str, str]:
    entries: Dict[str, str] = {}
    for d in DIRS.get(OS_NAME, []):
        if not os.path.isdir(d):
            continue
        try:
            for name in os.listdir(d):
                full = os.path.join(d, name)
                if os.path.isfile(full):
                    entries[full] = _file_hash(full)
        except PermissionError:
            continue
    return entries


def _snapshot_registry() -> Dict[str, str]:
    if OS_NAME != "windows":
        return {}
    import winreg  # type: ignore

    hives = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    entries: Dict[str, str] = {}
    for hive, path in RUN_KEYS:
        try:
            with winreg.OpenKey(hives[hive], path) as k:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    entries[f"{hive}\\{path}\\{name}"] = str(value)
                    i += 1
        except OSError:
            continue
    return entries


class PersistenceCollector(Collector):
    name = "persistence"

    def __init__(self) -> None:
        super().__init__()
        self.files: Dict[str, str] = {}
        self.registry: Dict[str, str] = {}

    def baseline(self) -> None:
        self.files = _snapshot_dirs()
        self.registry = _snapshot_registry()

    def poll(self) -> List[Dict[str, Any]]:
        events = []
        files = _snapshot_dirs()
        for path, h in files.items():
            if path not in self.files:
                events.append(make_event("persistence", "persistence_created", {
                    "mechanism": "file", "path": path, "sha256": h, "content_preview": _preview(path),
                }))
            elif self.files[path] != h:
                events.append(make_event("persistence", "persistence_modified", {
                    "mechanism": "file", "path": path, "sha256": h, "content_preview": _preview(path),
                }))
        for path in set(self.files) - set(files):
            events.append(make_event("persistence", "persistence_removed", {"mechanism": "file", "path": path}))
        self.files = files

        registry = _snapshot_registry()
        for key, value in registry.items():
            if self.registry.get(key) != value:
                events.append(make_event("persistence", "persistence_created", {
                    "mechanism": "registry_run_key", "path": key, "value": value,
                }))
        self.registry = registry
        return events
