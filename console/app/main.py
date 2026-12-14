"""Console EDR : API d'ingestion, API du tableau de bord et analyste IA.

Lancement :  uvicorn app.main:app --host 127.0.0.1 --port 8000   (depuis le dossier console/)
"""
from __future__ import annotations

import hmac
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .analyst import Analyst
from .config import load_settings
from .db import Database
from .detection import DetectionEngine
from .ingest import IngestService
from .providers import build_provider

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("console")

settings = load_settings()
db = Database(settings.db_path)
engine = DetectionEngine.from_directory(settings.rules_dir)
ingestor = IngestService(db, engine, settings.dedup_minutes, settings.ai_min_level)
try:
    provider = build_provider(settings)
except Exception as exc:  # SDK absent, etc. : la console reste utilisable sans IA
    log.error("Fournisseur IA indisponible (%s) : analyste désactivé", exc)
    provider = None
analyst = Analyst(db, provider, settings.ai_max_per_hour, settings.hunt_interval_minutes)
log.info("%d règles de détection chargées", len(engine.rules))


@asynccontextmanager
async def lifespan(_: FastAPI):
    analyst.start()
    yield
    analyst.stop()


app = FastAPI(title="AI-EDR Console", version="0.1.0", lifespan=lifespan)
STATIC = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC), name="static")


# ---------- ingestion (agents) ----------
class HostIn(BaseModel):
    agent_id: str = Field(min_length=8, max_length=64)
    hostname: Optional[str] = Field(default=None, max_length=255)
    os: Optional[str] = Field(default=None, max_length=32)
    os_version: Optional[str] = Field(default=None, max_length=255)
    agent_version: Optional[str] = Field(default=None, max_length=32)


class EventIn(BaseModel):
    event_id: str = Field(min_length=8, max_length=64)
    timestamp: str
    category: Literal["process", "network", "file", "persistence", "auth", "agent"]
    action: str = Field(max_length=64)
    data: Dict[str, Any] = {}


class IngestIn(BaseModel):
    host: HostIn
    events: List[EventIn] = Field(max_length=1000)


def require_agent_token(authorization: str = Header(default="")) -> None:
    expected = f"Bearer {settings.token}"
    if not hmac.compare_digest(authorization.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="jeton d'agent invalide")


@app.post("/api/v1/ingest", dependencies=[Depends(require_agent_token)])
def ingest(payload: IngestIn) -> Dict[str, int]:
    return ingestor.ingest(payload.host.model_dump(), [e.model_dump() for e in payload.events])


# ---------- API du tableau de bord ----------
def _since(hours: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


@app.get("/api/stats")
def stats() -> Dict[str, Any]:
    by_level = {r["level"]: r["n"] for r in db.query(
        "SELECT level, COUNT(*) n FROM alerts WHERE status IN ('new','investigating') GROUP BY level")}
    verdicts = {r["ai_verdict"]: r["n"] for r in db.query(
        "SELECT ai_verdict, COUNT(*) n FROM alerts WHERE ai_verdict IS NOT NULL GROUP BY ai_verdict")}
    timeline = db.query(
        "SELECT substr(timestamp,1,15)||'0' AS bucket, category, COUNT(*) n FROM events WHERE timestamp>=? "
        "GROUP BY bucket, category ORDER BY bucket", (_since(6),))
    return {
        "hosts_total": db.one("SELECT COUNT(*) n FROM hosts")["n"],
        "hosts_online": db.one("SELECT COUNT(*) n FROM hosts WHERE last_seen>=?", (_since(3 / 60),))["n"],
        "events_24h": db.one("SELECT COUNT(*) n FROM events WHERE timestamp>=?", (_since(24),))["n"],
        "open_alerts": by_level,
        "ai_verdicts": verdicts,
        "ai_pending": db.one("SELECT COUNT(*) n FROM alerts WHERE ai_status IN ('pending','running')")["n"],
        "ai_provider": provider.name if provider else "none",
        "ai_model": provider.model if provider else None,
        "ai_error": analyst.config_error,
        "rules": len(engine.rules),
        "timeline": timeline,
    }


@app.get("/api/hosts")
def hosts() -> List[Dict[str, Any]]:
    return db.query(
        """SELECT h.*, (SELECT COUNT(*) FROM alerts a WHERE a.agent_id=h.agent_id AND a.status IN ('new','investigating')) open_alerts,
                  (SELECT COUNT(*) FROM events e WHERE e.agent_id=h.agent_id) events
           FROM hosts h ORDER BY last_seen DESC""")


@app.get("/api/alerts")
def alerts(status: Optional[str] = None, level: Optional[str] = None, limit: int = Query(200, le=1000)) -> List[Dict[str, Any]]:
    sql, params = "SELECT * FROM alerts WHERE 1=1", []
    if status == "open":
        sql += " AND status IN ('new','investigating')"
    elif status:
        sql += " AND status=?"
        params.append(status)
    if level:
        sql += " AND level=?"
        params.append(level)
    return db.query(sql + " ORDER BY last_seen DESC LIMIT ?", tuple(params + [limit]))


@app.get("/api/alerts/{alert_id}")
def alert_detail(alert_id: int) -> Dict[str, Any]:
    a = db.one("SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not a:
        raise HTTPException(404, "alerte introuvable")
    ids = list(dict.fromkeys((a["event_ids"] or []) + ((a["ai_analysis"] or {}).get("related_event_ids") or [])))
    marks = ",".join("?" * len(ids)) or "''"
    a["events"] = db.query(f"SELECT * FROM events WHERE event_id IN ({marks}) ORDER BY timestamp", tuple(ids))
    return a


class AlertUpdate(BaseModel):
    status: Literal["new", "investigating", "true_positive", "false_positive", "closed"]


@app.patch("/api/alerts/{alert_id}")
def update_alert(alert_id: int, body: AlertUpdate) -> Dict[str, Any]:
    with db.tx() as c:
        if not c.execute("UPDATE alerts SET status=? WHERE id=?", (body.status, alert_id)).rowcount:
            raise HTTPException(404, "alerte introuvable")
    return {"id": alert_id, "status": body.status}


@app.post("/api/alerts/{alert_id}/reanalyze")
def reanalyze(alert_id: int) -> Dict[str, Any]:
    if provider is None:
        raise HTTPException(400, "aucun fournisseur IA configuré")
    with db.tx() as c:
        if not c.execute("UPDATE alerts SET ai_status='pending', ai_error=NULL WHERE id=? AND source='rule'", (alert_id,)).rowcount:
            raise HTTPException(404, "alerte introuvable ou issue de la chasse IA")
    return {"id": alert_id, "ai_status": "pending"}


@app.get("/api/events")
def events(host: Optional[str] = None, category: Optional[str] = None, q: Optional[str] = None,
           limit: int = Query(200, le=2000)) -> List[Dict[str, Any]]:
    sql, params = "SELECT * FROM events WHERE category!='agent'", []
    if host:
        sql += " AND agent_id=?"
        params.append(host)
    if category:
        sql += " AND category=?"
        params.append(category)
    if q:
        sql += " AND (data LIKE ? OR action LIKE ? OR hostname LIKE ?)"
        params += [f"%{q}%"] * 3
    return db.query(sql + " ORDER BY timestamp DESC LIMIT ?", tuple(params + [limit]))


@app.get("/api/hunts")
def hunts(limit: int = Query(50, le=500)) -> List[Dict[str, Any]]:
    return db.query("SELECT * FROM hunts ORDER BY id DESC LIMIT ?", (limit,))


@app.post("/api/hunts/run")
def run_hunt() -> Dict[str, str]:
    if provider is None:
        raise HTTPException(400, "aucun fournisseur IA configuré")
    analyst.hunt_requested.set()
    return {"status": "chasse planifiée"}


@app.get("/api/rules")
def rules() -> List[Dict[str, Any]]:
    return [{"id": r.id, "title": r.title, "level": r.level, "mitre": r.mitre, "category": r.category,
             "description": r.description, "threshold": r.threshold} for r in engine.rules]


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")
