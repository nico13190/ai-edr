"""Nouvelles connexions réseau (sortantes établies et ports en écoute)."""
from __future__ import annotations

import socket
from typing import Any, Dict, List, Set, Tuple

import psutil

from .base import Collector, make_event

ConnKey = Tuple[int, str, str, str]


def _iter_connections():
    """psutil.net_connections() exige root sur macOS : on retombe alors sur
    l'énumération processus par processus (limitée aux processus de l'utilisateur)."""
    try:
        for c in psutil.net_connections(kind="inet"):
            yield c, c.pid
        return
    except (psutil.AccessDenied, PermissionError):
        pass
    for p in psutil.process_iter():
        try:
            conns = p.net_connections(kind="inet") if hasattr(p, "net_connections") else p.connections(kind="inet")
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        for c in conns:
            yield c, p.pid


def _addr(a) -> str:
    return f"{a.ip}:{a.port}" if a else ""


class NetworkCollector(Collector):
    name = "network"

    def __init__(self) -> None:
        super().__init__()
        self.seen: Set[ConnKey] = set()
        self._names: Dict[int, str] = {}

    def _snapshot(self) -> Dict[ConnKey, Tuple[Any, int]]:
        snap: Dict[ConnKey, Tuple[Any, int]] = {}
        for c, pid in _iter_connections():
            if c.status not in (psutil.CONN_ESTABLISHED, psutil.CONN_LISTEN):
                continue
            key = (pid or 0, c.status, _addr(c.laddr), _addr(c.raddr))
            snap[key] = (c, pid or 0)
        return snap

    def baseline(self) -> None:
        self.seen = set(self._snapshot())

    def _proc_name(self, pid: int):
        if pid not in self._names:
            try:
                self._names[pid] = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                return None
        return self._names.get(pid)

    def poll(self) -> List[Dict[str, Any]]:
        events = []
        snap = self._snapshot()
        for key, (c, pid) in snap.items():
            if key in self.seen:
                continue
            listening = c.status == psutil.CONN_LISTEN
            data = {
                "pid": pid,
                "process_name": self._proc_name(pid),
                "protocol": "tcp" if c.type == socket.SOCK_STREAM else "udp",
                "local_ip": c.laddr.ip if c.laddr else None,
                "local_port": c.laddr.port if c.laddr else None,
                "remote_ip": c.raddr.ip if c.raddr else None,
                "remote_port": c.raddr.port if c.raddr else None,
                "status": c.status,
            }
            events.append(make_event("network", "port_listening" if listening else "connection_opened", data))
        self.seen = set(snap)
        return events
