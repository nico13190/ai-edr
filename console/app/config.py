"""Configuration par variables d'environnement (fichier .env chargé s'il existe)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env = ROOT / ".env"
    if not env.exists():
        return
    for line in env.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()


@dataclass(frozen=True)
class Settings:
    token: str = os.environ.get("EDR_TOKEN") or ""
    db_path: str = os.environ.get("EDR_DB", str(ROOT / "edr.db"))
    rules_dir: Path = Path(os.environ.get("EDR_RULES_DIR", ROOT / "app" / "rules"))

    # IA : claude | ollama | none
    ai_provider: str = os.environ.get("AI_PROVIDER", "claude").lower()
    claude_model: str = os.environ.get("CLAUDE_MODEL", "claude-opus-5-5")
    claude_effort: str = os.environ.get("CLAUDE_EFFORT", "medium")
    ollama_url: str = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
    ollama_model: str = os.environ.get("OLLAMA_MODEL", "qwen2.5:7b")

    ai_min_level: str = os.environ.get("AI_MIN_LEVEL", "low")
    ai_max_per_hour: int = int(os.environ.get("AI_MAX_PER_HOUR", "60"))
    hunt_interval_minutes: int = int(os.environ.get("HUNT_INTERVAL_MINUTES", "30"))
    dedup_minutes: int = int(os.environ.get("DEDUP_MINUTES", "10"))


def load_settings() -> Settings:
    s = Settings()
    if not s.token:
        token = secrets.token_urlsafe(32)
        os.environ["EDR_TOKEN"] = token
        print(f"\n[!] EDR_TOKEN absent : jeton temporaire généré pour cette session :\n    {token}\n")
        s = Settings()
    return s
