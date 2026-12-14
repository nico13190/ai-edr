"""Détection des nouveaux processus (équivalent simplifié de Sysmon Event ID 1)."""
from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

import psutil

from .base import Collector, make_event, sha256_file

# (pid, create_time) identifie un processus de façon unique malgré la réutilisation des PID
ProcKey = Tuple[int, float]


def _key(p: psutil.Process) -> ProcKey:
    try:
        return (p.pid, p.create_time())
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return (p.pid, 0.0)


def describe_process(p: psutil.Process) -> Dict[str, Any]:
    info: Dict[str, Any] = {"pid": p.pid}
    with p.oneshot():
        for field, getter in (
            ("name", p.name),
            ("exe", p.exe),
            ("cmdline", lambda: " ".join(p.cmdline())),
            ("user", p.username),
            ("ppid", p.ppid),
            ("cwd", p.cwd),
        ):
            try:
                info[field] = getter()
            except (psutil.AccessDenied, psutil.ZombieProcess, psutil.NoSuchProcess, OSError):
                info[field] = None
    try:
        parent = p.parent()
        if parent is not None:
            info["parent_name"] = parent.name()
            try:
                info["parent_cmdline"] = " ".join(parent.cmdline())
            except (psutil.AccessDenied, psutil.ZombieProcess):
                info["parent_cmdline"] = None
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        pass
    info["sha256"] = sha256_file(info.get("exe"))
    return info


class ProcessCollector(Collector):
    name = "process"

    def __init__(self) -> None:
        super().__init__()
        self.seen: Set[ProcKey] = set()

    def baseline(self) -> None:
        self.seen = {_key(p) for p in psutil.process_iter()}

    def poll(self) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        current: Set[ProcKey] = set()
        for p in psutil.process_iter():
            k = _key(p)
            current.add(k)
            if k in self.seen:
                continue
            try:
                events.append(make_event("process", "process_start", describe_process(p)))
            except psutil.NoSuchProcess:
                continue  # processus déjà terminé
        self.seen = current
        return events
