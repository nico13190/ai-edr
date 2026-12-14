"""Tâches que la console peut demander à l'agent.

Sécurité : l'agent n'exécute QUE les tâches de cette liste blanche, toutes en lecture seule.
La console ne peut jamais lui faire exécuter une commande arbitraire : même compromise,
elle ne devient pas un outil de prise de contrôle des postes.
"""
from __future__ import annotations

from typing import Any, Callable, Dict

from .benchmark import run_benchmark
from .patches import run_patch_scan

ALLOWED_TASKS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "benchmark": run_benchmark,
    "patch_scan": run_patch_scan,
}
