"""Événements d'authentification : sudo, SSH, échecs de connexion.

- macOS   : journal unifié via `log show` (sudo, sshd, authd)
- Linux   : /var/log/auth.log ou /var/log/secure (lecture incrémentale)
- Windows : journal Security via `wevtutil` (4624 succès, 4625 échec, 4672 privilèges)
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any, Dict, List, Optional

from .base import OS_NAME, Collector, make_event

FAILED = re.compile(r"(Failed password|authentication failure|incorrect password|Invalid user|FAILED)", re.I)
SUDO_CMD = re.compile(r"sudo.*?:\s*(?P<user>\S+)\s*:.*?COMMAND=(?P<cmd>.+)$")
SSH_OK = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")
SSH_FAIL = re.compile(r"Failed \S+ for (invalid user )?(?P<user>\S+) from (?P<ip>\S+)")


def parse_line(line: str) -> Optional[Dict[str, Any]]:
    """Transforme une ligne de log texte (Linux/macOS) en événement, ou None."""
    m = SSH_OK.search(line)
    if m:
        return make_event("auth", "login_success", {"service": "ssh", **m.groupdict(), "raw": line[:500]})
    m = SSH_FAIL.search(line)
    if m:
        return make_event("auth", "login_failed", {"service": "ssh", "user": m["user"], "ip": m["ip"], "raw": line[:500]})
    m = SUDO_CMD.search(line)
    if m:
        return make_event("auth", "sudo_command", {"user": m["user"], "command": m["cmd"].strip(), "raw": line[:500]})
    if FAILED.search(line):
        return make_event("auth", "login_failed", {"service": "system", "raw": line[:500]})
    return None


class AuthCollector(Collector):
    name = "auth"

    LINUX_FILES = ["/var/log/auth.log", "/var/log/secure"]

    def __init__(self, interval: int = 10) -> None:
        super().__init__()
        self.interval = interval
        self.offset = 0
        self.linux_file = next((f for f in self.LINUX_FILES if os.access(f, os.R_OK)), None)

    def supported(self) -> bool:
        if OS_NAME == "linux":
            return self.linux_file is not None
        return OS_NAME in ("macos", "windows")

    def baseline(self) -> None:
        if self.linux_file:
            self.offset = os.path.getsize(self.linux_file)

    def poll(self) -> List[Dict[str, Any]]:
        if OS_NAME == "linux":
            return self._poll_linux()
        if OS_NAME == "macos":
            return self._poll_macos()
        if OS_NAME == "windows":
            return self._poll_windows()
        return []

    def _poll_linux(self) -> List[Dict[str, Any]]:
        size = os.path.getsize(self.linux_file)
        if size < self.offset:  # rotation du fichier
            self.offset = 0
        with open(self.linux_file, "r", errors="replace") as f:
            f.seek(self.offset)
            lines = f.readlines()
            self.offset = f.tell()
        return [e for e in (parse_line(l) for l in lines) if e]

    def _poll_macos(self) -> List[Dict[str, Any]]:
        predicate = ('process == "sudo" OR process == "sshd" OR '
                     '(process == "authd" AND eventMessage CONTAINS[c] "fail")')
        try:
            out = subprocess.run(
                ["log", "show", "--last", f"{self.interval + 2}s", "--style", "syslog", "--predicate", predicate],
                capture_output=True, text=True, timeout=20,
            ).stdout
        except (OSError, subprocess.TimeoutExpired):
            return []
        return [e for e in (parse_line(l) for l in out.splitlines()[1:]) if e]

    def _poll_windows(self) -> List[Dict[str, Any]]:
        query = f"*[System[(EventID=4624 or EventID=4625 or EventID=4672) and TimeCreated[timediff(@SystemTime) <= {(self.interval + 2) * 1000}]]]"
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"Get-WinEvent -LogName Security -FilterXPath '{query}' -ErrorAction SilentlyContinue | "
                 "Select-Object Id, TimeCreated, Message | ConvertTo-Json -Depth 2"],
                capture_output=True, text=True, timeout=30,
            ).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return []
        if not out:
            return []
        records = json.loads(out)
        if isinstance(records, dict):
            records = [records]
        actions = {4624: "login_success", 4625: "login_failed", 4672: "privileged_logon"}
        return [make_event("auth", actions.get(r["Id"], "auth_event"), {
            "service": "windows", "event_id": r["Id"], "raw": (r.get("Message") or "")[:800],
        }) for r in records]
