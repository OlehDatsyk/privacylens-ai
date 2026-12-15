"""Response shapes shared by several routers. Finding values are never included unless explicitly revealed."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.detection.categories import entity_info
from app.models import AIResult, CustomRecognizer, Document, Export, Finding, Scan, User, Workspace


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    full_name: str
    last_workspace_id: uuid.UUID | None = None
    created_at: datetime


def user_out(user: User) -> UserOut:
    return UserOut.model_validate(user)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth token type, not a secret
    expires_in: int
    user: UserOut


def workspace_out(w: Workspace, role: str) -> dict[str, Any]:
    return {
        "id": w.id,
        "name": w.name,
        "role": role,
        "ai_mode": w.ai_mode,
        "ai_consent_at": w.ai_consent_at,
        "retention_days": w.retention_days,
        "export_retention_days": w.export_retention_days,
        "score_threshold": w.score_threshold,
        "disabled_entities": w.disabled_entities,
        "replacement_style": w.replacement_style,
        "created_at": w.created_at,
    }


def scan_out(s: Scan | None) -> dict[str, Any] | None:
    if s is None:
        return None
    return {
        "id": s.id,
        "document_id": s.document_id,
        "status": s.status,
        "progress": s.progress,
        "score_threshold": s.score_threshold,
        "engine": s.engine,
        "stats": s.stats,
        "warnings": s.warnings,
        "error_message": s.error_message,
        "created_at": s.created_at,
        "started_at": s.started_at,
        "completed_at": s.completed_at,
    }


def document_out(
    d: Document, *, scan: Scan | None = None, counts: dict[str, int] | None = None
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": d.id,
        "filename": d.filename,
        "format": d.format,
        "size_bytes": d.size_bytes,
        "sha256": d.sha256,
        "status": d.status,
        "properties": d.properties,
        "warnings": d.warnings,
        "malware_scan": d.malware_scan,
        "latest_scan_id": d.latest_scan_id,
        "created_by": d.created_by,
        "created_at": d.created_at,
        "expires_at": d.expires_at,
        "original_stored": d.blob_id is not None,
    }
    if scan is not None:
        out["latest_scan"] = scan_out(scan)
    if counts is not None:
        out["finding_counts"] = counts
    return out


def finding_out(f: Finding, *, value: str | None = None, context: str | None = None) -> dict[str, Any]:
    _, label, _ = entity_info(f.entity_type)
    out: dict[str, Any] = {
        "id": f.id,
        "scan_id": f.scan_id,
        "entity_type": f.entity_type,
        "entity_label": label,
        "category": f.category,
        "masked_preview": f.masked_preview,
        "confidence": f.confidence,
        "method": f.method,
        "recognizer": f.recognizer,
        "location": {k: v for k, v in (f.location or {}).items() if k not in ("segment",)},
        "segment": (f.location or {}).get("segment"),
        "location_label": f.location_label,
        "recommended_action": f.recommended_action,
        "explanation": f.explanation,
        "status": f.status,
        "replacement": f.replacement,
        "edited": f.edited,
        "ai_assessment": f.ai_assessment,
        "reviewed_at": f.reviewed_at,
        "created_at": f.created_at,
    }
    if value is not None:
        out["value"] = value
        out["context"] = context or ""
    return out


def export_out(e: Export, *, document: Document | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": e.id,
        "document_id": e.document_id,
        "scan_id": e.scan_id,
        "status": e.status,
        "format": e.format,
        "filename": e.filename,
        "options": e.options,
        "size_bytes": e.size_bytes,
        "sha256": e.sha256,
        "findings_redacted": e.findings_redacted,
        "occurrences_redacted": e.occurrences_redacted,
        "verification": e.verification,
        "warnings": e.warnings,
        "error_message": e.error_message,
        "download_count": e.download_count,
        "downloadable": e.status == "completed" and e.blob_id is not None,
        "created_by": e.created_by,
        "created_at": e.created_at,
        "completed_at": e.completed_at,
        "expires_at": e.expires_at,
    }
    if document is not None:
        out["document_filename"] = document.filename
    return out


def recognizer_out(r: CustomRecognizer) -> dict[str, Any]:
    return {
        "id": r.id,
        "name": r.name,
        "entity_type": r.entity_type,
        "pattern": r.pattern,
        "score": r.score,
        "context_words": r.context_words,
        "category": r.category,
        "enabled": r.enabled,
        "created_at": r.created_at,
    }


def ai_result_out(a: AIResult) -> dict[str, Any]:
    return {
        "id": a.id,
        "document_id": a.document_id,
        "task": a.task,
        "source": a.source,
        "provider": a.provider,
        "model": a.model,
        "data_shared": a.data_shared,
        "input_chars": a.input_chars,
        "output": a.output,
        "validation": a.validation,
        "created_at": a.created_at,
    }
