"""Liveness/readiness probes and non-secret system status."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import __version__
from app.ai.providers import provider_status
from app.config import get_settings
from app.db import get_db
from app.detection.engine import engine_info
from app.services.jobs import worker_info

router = APIRouter(prefix="/api/health", tags=["health"])


@router.get("")
def liveness() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@router.get("/ready")
def readiness(db: Session = Depends(get_db)) -> JSONResponse:
    checks: dict[str, Any] = {}
    try:
        db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:
        checks["database"] = f"error: {type(exc).__name__}"
        return JSONResponse({"status": "unavailable", "checks": checks}, status_code=503)
    healthy = True
    try:
        checks["migration"] = db.scalar(text("SELECT version_num FROM alembic_version"))
    except Exception:
        db.rollback()
        checks["migration"] = "missing"
        healthy = False
    ai = provider_status()
    s = get_settings()
    checks["ai"] = {
        "configured": ai["configured"],
        "provider": ai["provider"],
        "document_content_allowed": s.ai_allow_document_content,
    }
    info = engine_info()
    checks["detection"] = {"mode": info.mode, "ner": info.ner, "model": info.model}
    checks["storage"] = s.storage_backend
    checks["encryption_key"] = "configured" if s.data_encryption_key else "development default"
    checks["worker"] = {k: v for k, v in worker_info().items() if k != "pid"}
    db.rollback()
    return JSONResponse(
        {"status": "ok" if healthy else "degraded", "version": __version__, "checks": checks},
        status_code=200 if healthy else 503,
    )
