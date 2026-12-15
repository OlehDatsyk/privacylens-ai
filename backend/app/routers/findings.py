"""Findings review: list (masked), reveal, confirm / reject / ignore / edit, bulk actions and manual additions.

Nothing is redacted here. Confirming a finding only marks it for the next export.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.crypto import decrypt_text, encrypt_text
from app.db import get_db
from app.deps import WorkspaceContext, get_in_workspace, require_role, workspace_context
from app.detection import engine
from app.detection.categories import entity_info
from app.documents import sandbox
from app.documents.redact import value_pattern
from app.models import Document, Finding, Role
from app.ratelimit import enforce
from app.schemas import finding_out
from app.services import audit, jobs
from app.storage import get_blob

router = APIRouter(prefix="/api/workspaces/{workspace_id}/documents/{document_id}", tags=["findings"])

Status = Literal["pending", "confirmed", "rejected", "ignored"]
ACTIONS: dict[str, str] = {
    "confirm": "confirmed",
    "redact": "confirmed",
    "reject": "rejected",
    "ignore": "ignored",
    "reset": "pending",
}
_ENTITY = r"^[A-Z][A-Z0-9_]{2,39}$"


class FindingPatch(BaseModel):
    status: Status | None = None
    replacement: str | None = Field(default=None, max_length=80)
    entity_type: str | None = Field(default=None, pattern=_ENTITY)
    text: str | None = Field(default=None, min_length=1, max_length=500)


class BulkIn(BaseModel):
    action: Literal["confirm", "redact", "reject", "ignore", "reset"]
    ids: list[uuid.UUID] | None = Field(default=None, max_length=5000)
    # Filters (used when ids is empty): all findings of the latest scan matching them.
    category: str | None = Field(default=None, max_length=20)
    entity_type: str | None = Field(default=None, pattern=_ENTITY)
    min_confidence: float | None = Field(default=None, ge=0, le=1)
    status: Status | None = None
    recommended_action: Literal["redact", "review"] | None = None
    # Apply to every finding with the same value as this one (same document).
    same_value_as: uuid.UUID | None = None


class RevealIn(BaseModel):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=200)


class ManualIn(BaseModel):
    text: str = Field(min_length=2, max_length=500)
    entity_type: str = Field(default="MANUAL_REDACTION", pattern=_ENTITY)
    replacement: str | None = Field(default=None, max_length=80)


def _doc(db: Session, ctx: WorkspaceContext, document_id: uuid.UUID) -> Document:
    return get_in_workspace(db, Document, document_id, ctx, "Document")


def _check_replacement(replacement: str | None, value: str) -> str | None:
    if replacement is None:
        return None
    replacement = " ".join(replacement.split())
    if not replacement:
        return None
    if value.strip() and value.strip().lower() in replacement.lower():
        raise HTTPException(
            status_code=422, detail="The replacement text must not contain the redacted value."
        )
    return replacement


@router.get("/findings")
def list_findings(
    document_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(workspace_context),
    db: Session = Depends(get_db),
    scan_id: uuid.UUID | None = None,
    status: Status | None = None,
    category: str | None = Query(None, max_length=20),
    entity_type: str | None = Query(None, max_length=40),
    min_confidence: float | None = Query(None, ge=0, le=1),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0, le=1_000_000),
) -> dict[str, Any]:
    doc = _doc(db, ctx, document_id)
    target = scan_id or doc.latest_scan_id
    if target is None:
        return {"total": 0, "items": [], "scan_id": None, "summary": {}}
    stmt = select(Finding).where(
        Finding.scan_id == target, Finding.document_id == doc.id, Finding.workspace_id == ctx.workspace_id
    )
    if status:
        stmt = stmt.where(Finding.status == status)
    if category:
        stmt = stmt.where(Finding.category == category)
    if entity_type:
        stmt = stmt.where(Finding.entity_type == entity_type)
    if min_confidence is not None:
        stmt = stmt.where(Finding.confidence >= min_confidence)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(Finding.location_label, Finding.created_at, Finding.id).limit(limit).offset(offset)
    ).all()
    summary_rows = db.execute(
        select(Finding.category, Finding.entity_type, Finding.status, func.count())
        .where(Finding.scan_id == target)
        .group_by(Finding.category, Finding.entity_type, Finding.status)
    ).all()
    summary: dict[str, Any] = {"by_status": {}, "by_category": {}, "by_entity": {}}
    for cat, ent, st, n in summary_rows:
        summary["by_status"][st] = summary["by_status"].get(st, 0) + n
        summary["by_category"][cat] = summary["by_category"].get(cat, 0) + n
        summary["by_entity"][ent] = summary["by_entity"].get(ent, 0) + n
    return {"total": total, "scan_id": target, "items": [finding_out(f) for f in rows], "summary": summary}


@router.post("/findings/reveal")
def reveal(
    body: RevealIn,
    document_id: uuid.UUID,
    request: Request,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """The detected text and its context, for reviewers. Audited."""
    enforce(request, "reveal", limit=120, window_seconds=60, subject=str(ctx.user.id))
    doc = _doc(db, ctx, document_id)
    rows = db.scalars(
        select(Finding).where(
            Finding.id.in_(body.ids), Finding.document_id == doc.id, Finding.workspace_id == ctx.workspace_id
        )
    ).all()
    audit.record(
        db,
        "findings.revealed",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        details={"count": len(rows)},
        ip_address=ctx.ip,
    )
    db.commit()
    return [finding_out(f, value=decrypt_text(f.text_enc), context=decrypt_text(f.context_enc)) for f in rows]


def _apply_status(f: Finding, status: str, user_id: uuid.UUID) -> None:
    f.status = status
    f.reviewed_by = user_id
    f.reviewed_at = datetime.now(UTC)


@router.patch("/findings/{finding_id}")
def update_finding(
    document_id: uuid.UUID,
    finding_id: uuid.UUID,
    body: FindingPatch,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    doc = _doc(db, ctx, document_id)
    f = db.scalar(
        select(Finding).where(
            Finding.id == finding_id, Finding.document_id == doc.id, Finding.workspace_id == ctx.workspace_id
        )
    )
    if f is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    changes: dict[str, Any] = {}
    value = decrypt_text(f.text_enc)
    if body.text is not None and body.text.strip() != value:
        new_value = " ".join(body.text.split()) if "\n" not in body.text else body.text.strip()
        if value_pattern(new_value) is None:
            raise HTTPException(status_code=422, detail="The edited text must be at least 3 characters long.")
        f.text_enc = encrypt_text(new_value)
        f.masked_preview = engine.mask(new_value, body.entity_type or f.entity_type)
        f.value_hash = engine.value_hash(new_value)
        f.edited = True
        value = new_value
        changes["text_edited"] = True
    if body.entity_type is not None and body.entity_type != f.entity_type:
        f.entity_type = body.entity_type
        f.category = entity_info(body.entity_type)[0]
        changes["entity_type"] = body.entity_type
    if "replacement" in body.model_fields_set:
        f.replacement = _check_replacement(body.replacement, value)
        changes["replacement"] = True
    if body.status is not None:
        _apply_status(f, body.status, ctx.user.id)
        changes["status"] = body.status
    audit.record(
        db,
        "finding.updated",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="finding",
        target_id=f.id,
        details=changes,
        ip_address=ctx.ip,
    )
    db.commit()
    return finding_out(f)


@router.post("/findings/bulk")
def bulk_update(
    body: BulkIn,
    document_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    doc = _doc(db, ctx, document_id)
    if doc.latest_scan_id is None:
        raise HTTPException(status_code=409, detail="The document has not been scanned yet.")
    stmt = select(Finding).where(
        Finding.document_id == doc.id,
        Finding.workspace_id == ctx.workspace_id,
        Finding.scan_id == doc.latest_scan_id,
    )
    if body.ids:
        stmt = stmt.where(Finding.id.in_(body.ids))
    elif body.same_value_as:
        ref = db.scalar(
            select(Finding).where(Finding.id == body.same_value_as, Finding.document_id == doc.id)
        )
        if ref is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        stmt = stmt.where(Finding.value_hash == ref.value_hash)
    else:
        if not any(
            [
                body.category,
                body.entity_type,
                body.min_confidence is not None,
                body.status,
                body.recommended_action,
            ]
        ):
            raise HTTPException(status_code=422, detail="Select findings or give at least one filter.")
        if body.category:
            stmt = stmt.where(Finding.category == body.category)
        if body.entity_type:
            stmt = stmt.where(Finding.entity_type == body.entity_type)
        if body.min_confidence is not None:
            stmt = stmt.where(Finding.confidence >= body.min_confidence)
        if body.status:
            stmt = stmt.where(Finding.status == body.status)
        if body.recommended_action:
            stmt = stmt.where(Finding.recommended_action == body.recommended_action)
    rows = db.scalars(stmt).all()
    new_status = ACTIONS[body.action]
    for f in rows:
        _apply_status(f, new_status, ctx.user.id)
    audit.record(
        db,
        "findings.bulk_updated",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        details={"action": body.action, "count": len(rows)},
        ip_address=ctx.ip,
    )
    db.commit()
    return {"updated": len(rows), "status": new_status}


@router.post("/findings", status_code=201)
def add_manual_finding(
    body: ManualIn,
    document_id: uuid.UUID,
    request: Request,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Add text the detectors missed. It is confirmed immediately (a reviewer chose it) and redacted everywhere."""
    enforce(request, "manual-finding", limit=60, window_seconds=60, subject=str(ctx.user.id))
    doc = _doc(db, ctx, document_id)
    if doc.latest_scan_id is None or doc.blob_id is None:
        raise HTTPException(status_code=409, detail="Scan the document before adding findings.")
    value = body.text.strip()
    pattern = value_pattern(value)
    if pattern is None:
        raise HTTPException(status_code=422, detail="The text must be at least 3 characters long.")
    content = get_blob(db, doc.blob_id, ctx.workspace_id)
    try:
        extracted = sandbox.run("extract", doc.format, content, jobs.limits(), [])
    except sandbox.ParserError as exc:
        raise HTTPException(status_code=422, detail=exc.message) from exc
    first = None
    occurrences = 0
    for seg in extracted.segments:
        for m in pattern.finditer(seg.text):
            occurrences += 1
            if first is None:
                first = (seg, m.start(), m.end())
    if first is None:
        raise HTTPException(status_code=422, detail="That text does not occur in the document.")
    seg, start, end = first
    loc, label = engine.location_for(seg, start, end)
    loc["occurrences"] = occurrences
    category, _, _ = entity_info(body.entity_type)
    f = Finding(
        workspace_id=ctx.workspace_id,
        document_id=doc.id,
        scan_id=doc.latest_scan_id,
        entity_type=body.entity_type,
        category=category,
        text_enc=encrypt_text(value),
        context_enc=encrypt_text(engine.context_window(seg.text, start, end)),
        masked_preview=engine.mask(value, body.entity_type),
        value_hash=engine.value_hash(value),
        confidence=1.0,
        method="manual",
        recognizer="Reviewer",
        location=loc,
        location_label=f"{label} ({occurrences} occurrence{'s' if occurrences != 1 else ''})"[:200],
        recommended_action="redact",
        explanation="Added manually by a reviewer.",
        status="confirmed",
        replacement=_check_replacement(body.replacement, value),
        reviewed_by=ctx.user.id,
        reviewed_at=datetime.now(UTC),
    )
    db.add(f)
    audit.record(
        db,
        "finding.added_manually",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        details={"occurrences": occurrences},
        ip_address=ctx.ip,
    )
    db.commit()
    return finding_out(f)
