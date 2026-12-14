"""Outils communs aux tâches : exécution de commandes en lecture seule et modèle de contrôle."""
from __future__ import annotations

import os
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple

PASS, FAIL, UNKNOWN = "pass", "fail", "unknown"


def run(cmd: List[str], timeout: int = 60, stderr: bool = True) -> Tuple[int, str]:
    """Exécute une commande SANS shell (pas d'interpolation) et renvoie (code, sortie).

    stderr=False : ne renvoie que stdout (indispensable pour une sortie JSON à parser,
    certains outils comme Homebrew écrivant leur progression sur stderr).
    """
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + (p.stderr if stderr else "")).strip()
    except FileNotFoundError:
        return 127, f"commande introuvable : {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"délai dépassé ({timeout} s)"
    except OSError as exc:
        return 1, str(exc)


def powershell(script: str, timeout: int = 60) -> Tuple[int, str]:
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout)


def read_file(path: str) -> Optional[str]:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def check(id: str, title: str, severity: str, category: str, remediation: str,
          probe: Callable[[], Tuple[str, str]], mitre: Optional[List[str]] = None,
          reference: str = "") -> Dict[str, Any]:
    """Exécute une sonde et normalise le résultat. Une sonde qui plante donne 'unknown', jamais un crash."""
    try:
        status, evidence = probe()
    except Exception as exc:  # noqa: BLE001 - un contrôle défaillant ne doit pas interrompre le benchmark
        status, evidence = UNKNOWN, f"erreur de la sonde : {exc}"
    return {
        "id": id, "title": title, "severity": severity, "category": category,
        "status": status, "evidence": evidence[:600], "remediation": remediation,
        "mitre": mitre or [], "reference": reference,
    }
