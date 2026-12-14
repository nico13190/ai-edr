"""Moteur de détection : règles YAML au format inspiré de Sigma.

Exemple de règle :

    id: proc-download-exec
    title: Téléchargement puis exécution via shell
    level: high
    mitre: [T1105, T1059.004]
    category: process
    action: process_start
    condition: all            # all (défaut) ou any
    match:
      data.cmdline|re: '(curl|wget)\\s.*\\|\\s*(ba|z)?sh'
    not:
      data.parent_name|in: [brew]
    threshold:                # optionnel : N occurrences dans une fenêtre
      count: 5
      window_seconds: 60
      group_by: data.ip

Modificateurs : equals (défaut), contains, startswith, endswith, re, in, gte, lte.
Une valeur liste signifie "l'une des valeurs". Comparaisons insensibles à la casse.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

import yaml

LEVELS = ["low", "medium", "high", "critical"]


def get_field(event: Dict[str, Any], path: str) -> Any:
    cur: Any = event
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _match_one(value: Any, modifier: str, expected: Any) -> bool:
    if value is None:
        return False
    if modifier in ("gte", "lte"):
        try:
            v, e = float(value), float(expected)
        except (TypeError, ValueError):
            return False
        return v >= e if modifier == "gte" else v <= e
    v = str(value).lower()
    if modifier == "re":
        return re.search(str(expected), str(value), re.IGNORECASE) is not None
    e = str(expected).lower()
    if modifier in ("equals", "in"):
        return v == e
    if modifier == "contains":
        return e in v
    if modifier == "startswith":
        return v.startswith(e)
    if modifier == "endswith":
        return v.endswith(e)
    raise ValueError(f"modificateur inconnu : {modifier}")


def _match_clause(event: Dict[str, Any], key: str, expected: Any) -> bool:
    path, _, modifier = key.partition("|")
    modifier = modifier or "equals"
    value = get_field(event, path)
    options = expected if isinstance(expected, list) else [expected]
    return any(_match_one(value, modifier, o) for o in options)


@dataclass
class Rule:
    id: str
    title: str
    level: str
    description: str = ""
    mitre: List[str] = field(default_factory=list)
    category: Optional[str] = None
    action: Optional[str] = None
    condition: str = "all"
    match: Dict[str, Any] = field(default_factory=dict)
    exclude: Dict[str, Any] = field(default_factory=dict)
    threshold: Optional[Dict[str, Any]] = None
    os: Optional[List[str]] = None

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Rule":
        if d.get("level") not in LEVELS:
            raise ValueError(f"règle {d.get('id')}: niveau invalide {d.get('level')}")
        return cls(
            id=d["id"], title=d["title"], level=d["level"], description=d.get("description", ""),
            mitre=d.get("mitre", []), category=d.get("category"), action=d.get("action"),
            condition=d.get("condition", "all"), match=d.get("match", {}), exclude=d.get("not", {}),
            threshold=d.get("threshold"), os=d.get("os"),
        )

    def matches(self, event: Dict[str, Any]) -> bool:
        if self.category and event.get("category") != self.category:
            return False
        if self.action:
            actions = self.action if isinstance(self.action, list) else [self.action]
            if event.get("action") not in actions:
                return False
        if self.os and event.get("os") not in self.os:
            return False
        if self.match:
            results = (_match_clause(event, k, v) for k, v in self.match.items())
            if not (all(results) if self.condition == "all" else any(results)):
                return False
        if self.exclude and any(_match_clause(event, k, v) for k, v in self.exclude.items()):
            return False
        return True


@dataclass
class Detection:
    rule: Rule
    event_ids: List[str]
    group: str


class DetectionEngine:
    def __init__(self, rules: List[Rule]) -> None:
        self.rules = rules
        # (rule_id, agent_id, group) -> horodatages/ids récents, pour les règles à seuil
        self._windows: Dict[Tuple[str, str, str], Deque[Tuple[float, str]]] = defaultdict(deque)

    @classmethod
    def from_directory(cls, directory: Path) -> "DetectionEngine":
        rules: List[Rule] = []
        for f in sorted(directory.glob("*.yml")):
            for doc in yaml.safe_load_all(f.read_text()):
                if doc:
                    rules.append(Rule.from_dict(doc))
        ids = [r.id for r in rules]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"identifiants de règle en double : {dupes}")
        return cls(rules)

    def evaluate(self, event: Dict[str, Any], now: Optional[float] = None) -> List[Detection]:
        now = time.time() if now is None else now
        found: List[Detection] = []
        for rule in self.rules:
            if not rule.matches(event):
                continue
            if not rule.threshold:
                found.append(Detection(rule, [event["event_id"]], ""))
                continue
            group_by = rule.threshold.get("group_by")
            group = str(get_field(event, group_by) or "") if group_by else ""
            key = (rule.id, event.get("agent_id", ""), group)
            win = self._windows[key]
            win.append((now, event["event_id"]))
            horizon = now - rule.threshold.get("window_seconds", 60)
            while win and win[0][0] < horizon:
                win.popleft()
            if len(win) >= rule.threshold["count"]:
                found.append(Detection(rule, [eid for _, eid in win], group))
                win.clear()  # évite une alerte par événement au-delà du seuil
        return found
