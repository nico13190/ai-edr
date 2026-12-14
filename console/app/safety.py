"""Garde-fou déterministe sur les conseils générés par l'IA.

Un LLM peut halluciner une commande qui fait l'inverse de ce qu'il annonce
(ex. « activer le pare-feu : sudo spctl --master-disable », qui désactive Gatekeeper).
Ce filtre, indépendant du modèle, signale toute recommandation qui désactiverait
une protection. Il ne remplace pas la relecture humaine : il la rend obligatoire là où c'est grave.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

DANGEROUS = [
    (r"spctl\s+--(master|global)-disable", "désactive Gatekeeper"),
    (r"csrutil\s+disable", "désactive la protection SIP"),
    (r"socketfilterfw\s+--setglobalstate\s+off", "désactive le pare-feu macOS"),
    (r"fdesetup\s+disable", "désactive FileVault"),
    (r"Set-MpPreference\s+.*-Disable\w*\s+\$?true", "désactive Microsoft Defender"),
    (r"Set-NetFirewallProfile\s+.*-Enabled\s+\$?False", "désactive le pare-feu Windows"),
    (r"netsh\s+advfirewall\s+set\s+\w+\s+state\s+off", "désactive le pare-feu Windows"),
    (r"EnableLUA\W+0\b", "désactive l'UAC"),
    (r"\bufw\s+disable\b", "désactive le pare-feu ufw"),
    (r"systemctl\s+(stop|disable|mask)\s+(ufw|firewalld|nftables|apparmor|auditd)", "arrête un service de sécurité"),
    (r"\bsetenforce\s+0\b", "désactive SELinux"),
    (r"chmod\s+(-R\s+)?[0-7]?[67][0-7][67]\s+/etc/", "rend des fichiers système modifiables par tous"),
    (r"(curl|wget)\s[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh", "exécute un script distant sans vérification"),
    (r"rm\s+-rf\s+/(\s|$)", "supprime le système de fichiers"),
]


def unsafe_reason(text: Optional[str]) -> Optional[str]:
    for pattern, reason in DANGEROUS:
        if text and re.search(pattern, text, re.IGNORECASE):
            return reason
    return None


def flag_posture(summary: Dict[str, Any]) -> Dict[str, Any]:
    for p in summary.get("priorities", []):
        reason = unsafe_reason(p.get("how"))
        if reason:
            p["unsafe"] = reason
    return summary


def flag_actions(actions: List[str]) -> List[Dict[str, Any]]:
    return [{"text": a, "unsafe": unsafe_reason(a)} for a in actions]
