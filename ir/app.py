"""FastAPI app for incident response. Storage is SQLite (file or ':memory:'). No authentication: see SECURITY.md."""
from __future__ import annotations

import os
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .service import IncidentService, IRError

STATIC = Path(__file__).parent / "static"


class Open(BaseModel):
    analyst: str = Field(..., max_length=80)
    alert_type: str = Field(..., max_length=40)
    subject: str = Field(..., max_length=120)


class StepAction(BaseModel):
    step: str = Field(..., max_length=40)
    actor: str = Field(..., max_length=80)


class Note(BaseModel):
    actor: str = Field(..., max_length=80)
    text: str = Field(..., max_length=2000)


def create_app(db_path: str | None = None) -> FastAPI:
    svc = IncidentService(db_path or os.environ.get("IR_DB", ":memory:"))
    lock = threading.Lock()
    app = FastAPI(title="Automated Incident Response", version=__version__)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    def run(fn, *args):
        with lock:
            try:
                return fn(*args)
            except LookupError as exc:
                raise HTTPException(404, str(exc))
            except IRError as exc:
                raise HTTPException(400, str(exc))

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return (STATIC / "index.html").read_text(encoding="utf-8")

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.post("/api/incidents", status_code=201)
    def open_incident(body: Open) -> dict:
        return run(svc.open_incident, body.analyst, body.alert_type, body.subject)

    @app.get("/api/incidents")
    def list_incidents() -> list[dict]:
        return run(svc.list)

    @app.get("/api/incidents/{iid}")
    def get_incident(iid: int) -> dict:
        return run(svc.get, iid)

    @app.post("/api/incidents/{iid}/approve")
    def approve(iid: int, body: StepAction) -> dict:
        return run(svc.approve, iid, body.step, body.actor)

    @app.post("/api/incidents/{iid}/complete")
    def complete(iid: int, body: StepAction) -> dict:
        return run(svc.complete, iid, body.step, body.actor)

    @app.post("/api/incidents/{iid}/escalate")
    def escalate(iid: int, body: Note) -> dict:
        return run(svc.escalate, iid, body.actor, body.text)

    @app.post("/api/incidents/{iid}/close")
    def close(iid: int, body: Note) -> dict:
        return run(svc.close, iid, body.actor, body.text)

    @app.get("/api/metrics")
    def metrics() -> dict:
        return run(svc.metrics)

    return app
