"""Patch management, volet évaluation : inventaire des correctifs manquants, en LECTURE SEULE.

Sources : macOS (softwareupdate, Homebrew, fraîcheur XProtect), Linux (apt, dnf),
Windows (Windows Update via l'API COM). Chaque correctif est classé :
  - os_security : correctif de l'OS pour la version installée (priorité haute)
  - security    : correctif signalé comme sécurité par la source (apt -security, MSRC…)
  - browser     : navigateur (surface d'attaque majeure)
  - upgrade     : montée de version majeure (optionnelle, ne corrige pas forcément des failles)
  - app         : logiciel tiers en retard de version
"""
from __future__ import annotations

import json
import platform
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from ..collectors.base import OS_NAME
from .util import is_root, run

Items = List[Dict[str, Any]]
Source = Dict[str, Any]


def item(source: str, name: str, installed: str, available: str, kind: str, severity: str,
         restart: bool = False, ref: str = "") -> Dict[str, Any]:
    return {"source": source, "name": name, "installed": installed, "available": available, "kind": kind,
            "severity": severity, "restart": restart, "security": kind in ("os_security", "security", "browser"),
            "ref": ref}


# ---------------------------------------------------------------- macOS
def parse_softwareupdate(text: str, current_version: str) -> Items:
    items: Items = []
    major = current_version.split(".")[0]
    for m in re.finditer(r"\* Label: (?P<label>.+)\n\s*Title: (?P<title>[^,]+), Version: (?P<ver>[^,]+),(?P<rest>.*)", text):
        title, ver, rest = m["title"].strip(), m["ver"].strip(), m["rest"]
        restart = "restart" in rest.lower()
        low = title.lower()
        if low.startswith("macos"):
            if ver.split(".")[0] == major:
                items.append(item("softwareupdate", title, current_version, ver, "os_security", "high", restart, m["label"].strip()))
            else:
                items.append(item("softwareupdate", title, current_version, ver, "upgrade", "low", restart, m["label"].strip()))
        elif "security" in low or "rapid" in low or "background" in low:
            items.append(item("softwareupdate", title, "", ver, "os_security", "high", restart, m["label"].strip()))
        elif "safari" in low:
            items.append(item("softwareupdate", title, "", ver, "browser", "medium", restart, m["label"].strip()))
        else:
            items.append(item("softwareupdate", title, "", ver, "app", "low", restart, m["label"].strip()))
    return items


def mac_os_updates() -> Tuple[Items, Source]:
    current = platform.mac_ver()[0]
    code, out = run(["softwareupdate", "--list"], timeout=120)
    if "No new software available" in out:
        return [], {"name": "softwareupdate", "status": "ok", "note": "Système à jour"}
    if code not in (0,) and "Label:" not in out:
        return [], {"name": "softwareupdate", "status": "error", "note": out[-300:]}
    items = parse_softwareupdate(out, current)
    return items, {"name": "softwareupdate", "status": "ok", "note": f"{len(items)} mise(s) à jour disponible(s)"}


def parse_brew_outdated(text: str) -> Items:
    data = json.loads(text or "{}")
    items: Items = []
    for kind in ("formulae", "casks"):
        for p in data.get(kind, []):
            if p.get("pinned"):
                continue
            installed = ", ".join(p.get("installed_versions") or [])
            items.append(item("homebrew", p["name"], installed, p.get("current_version", ""), "app", "low"))
    return items


def brew_updates() -> Tuple[Items, Source]:
    if is_root():
        return [], {"name": "homebrew", "status": "skipped", "note": "Homebrew ne s'exécute pas en root : lancer l'agent sans sudo pour cet inventaire"}
    code, out = run(["brew", "outdated", "--json=v2"], timeout=120, stderr=False)
    if code == 127:
        return [], {"name": "homebrew", "status": "absent", "note": "Homebrew non installé"}
    try:
        items = parse_brew_outdated(out)
    except ValueError:
        return [], {"name": "homebrew", "status": "error", "note": out[-300:]}
    return items, {"name": "homebrew", "status": "ok", "note": f"{len(items)} paquet(s) en retard"}


def xprotect_freshness() -> Tuple[Items, Source]:
    """Les définitions anti-malware d'Apple (XProtect) doivent avoir moins de 30 jours."""
    code, out = run(["system_profiler", "SPInstallHistoryDataType", "-json"], timeout=90, stderr=False)
    try:
        hist = json.loads(out)["SPInstallHistoryDataType"]
    except (ValueError, KeyError):
        return [], {"name": "xprotect", "status": "error", "note": "historique d'installation illisible"}
    xp = [h for h in hist if "XProtect" in h.get("_name", "")]
    if not xp:
        return [], {"name": "xprotect", "status": "unknown", "note": "aucune mise à jour XProtect dans l'historique"}
    last = max(xp, key=lambda h: h.get("install_date", ""))
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(last["install_date"].replace("Z", "+00:00"))).days
    src = {"name": "xprotect", "status": "ok", "note": f"XProtect v{last.get('install_version')} installé il y a {age} j"}
    if age > 30:
        return [item("xprotect", "Définitions XProtect", str(last.get("install_version")), "plus récentes", "os_security", "high")], src
    return [], src


# ---------------------------------------------------------------- Linux
def parse_apt_upgradable(text: str) -> Items:
    items: Items = []
    for line in text.splitlines():
        m = re.match(r"^(?P<name>[^/\s]+)/(?P<suite>\S+)\s+(?P<new>\S+)\s+\S+\s+\[upgradable from: (?P<old>[^\]]+)\]", line)
        if m:
            sec = "-security" in m["suite"]
            items.append(item("apt", m["name"], m["old"], m["new"], "security" if sec else "app", "high" if sec else "low"))
    return items


def linux_updates() -> Tuple[Items, List[Source]]:
    code, out = run(["apt", "list", "--upgradable"], timeout=120)
    if code != 127:
        items = parse_apt_upgradable(out)
        return items, [{"name": "apt", "status": "ok",
                        "note": f"{len(items)} paquet(s) à mettre à jour (index apt du dernier `apt update`)"}]
    code, out = run(["dnf", "-q", "updateinfo", "list", "--security"], timeout=180)
    if code == 127:
        return [], [{"name": "linux", "status": "absent", "note": "ni apt ni dnf"}]
    items = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 3:
            items.append(item("dnf", cols[2], "", "", "security", "high" if "Important" in cols[1] or "Critical" in cols[1] else "medium", ref=cols[0]))
    return items, [{"name": "dnf", "status": "ok", "note": f"{len(items)} avis de sécurité en attente"}]


# ---------------------------------------------------------------- Windows
WU_SCRIPT = r"""
$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$r=$s.Search("IsInstalled=0 and IsHidden=0")
@($r.Updates | ForEach-Object { [pscustomobject]@{
  title=$_.Title; severity=$_.MsrcSeverity; kb=($_.KBArticleIDs -join ',');
  reboot=$_.RebootRequired; categories=(($_.Categories | ForEach-Object { $_.Name }) -join ',') } }) | ConvertTo-Json -Depth 3
"""


def windows_updates() -> Tuple[Items, List[Source]]:
    code, out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", WU_SCRIPT], timeout=300, stderr=False)
    if code != 0:
        return [], [{"name": "windows_update", "status": "error", "note": out[-300:]}]
    data = json.loads(out or "[]")
    data = [data] if isinstance(data, dict) else data
    sev = {"Critical": "critical", "Important": "high", "Moderate": "medium", "Low": "low"}
    items = []
    for u in data:
        is_sec = bool(u.get("severity")) or "Security" in (u.get("categories") or "")
        items.append(item("windows_update", u["title"], "", f"KB{u['kb']}" if u.get("kb") else "",
                          "security" if is_sec else "app", sev.get(u.get("severity") or "", "high" if is_sec else "low"),
                          bool(u.get("reboot"))))
    return items, [{"name": "windows_update", "status": "ok", "note": f"{len(items)} mise(s) à jour en attente"}]


# ---------------------------------------------------------------- point d'entrée
def run_patch_scan(_params: Dict[str, Any]) -> Dict[str, Any]:
    items: Items = []
    sources: List[Source] = []
    if OS_NAME == "macos":
        for fn in (mac_os_updates, brew_updates, xprotect_freshness):
            i, s = fn()
            items += i
            sources.append(s)
        os_version = platform.mac_ver()[0]
    elif OS_NAME == "linux":
        items, sources = linux_updates()
        os_version = platform.release()
    elif OS_NAME == "windows":
        items, sources = windows_updates()
        os_version = platform.version()
    else:
        raise RuntimeError(f"OS non pris en charge : {OS_NAME}")
    return {"os": OS_NAME, "os_version": os_version, "sources": sources, "items": items}
