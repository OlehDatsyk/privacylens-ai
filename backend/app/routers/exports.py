"""Exports: create a redacted copy from confirmed findings, export history, download, preview and deletion.

Every export is re-opened and searched for the redacted values before it can be downloaded; if anything is still
recoverable the file is discarded and the export is marked failed (see ``app.services.jobs.run_export``).
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.deps import WorkspaceContext, get_in_workspace, require_role, workspace_context
from app.documents import sandbox
from app.documents.formats import FORMATS
from app.models import Document, Export, Finding, Role, Scan
from app.ratelimit import enforce
from app.routers.documents import content_disposition, render_pdf_page
from app.schemas import export_out
from app.services import audit, jobs, usage
from app.services.retention import delete_export_file
from app.storage import get_blob, server_storage_full

router = APIRouter(prefix="/api/workspaces/{workspace_id}", tags=["exports"])

RUNNING = ("queued", "redacting", "verifying")


class ExportIn(BaseModel):
    style: Literal["label", "redacted", "mask"] | None = None
    # CSV/XLSX: prefix cells that start with = + - @ so spreadsheet apps do not run them as formulas.
    neutralize_formulas: bool = True
    # DOCX/XLSX: replace comment and revision author names with "Author".
    remove_authors: bool = True
    # Export even when some findings are still pending review (they are NOT redacted).
    allow_pending: bool = False


@router.post("/documents/{document_id}/exports", status_code=status.HTTP_202_ACCEPTED)
def create_export(
    document_id: uuid.UUID,
    body: ExportIn,
    request: Request,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = get_settings()
    enforce(request, "export", limit=30, window_seconds=60, subject=str(ctx.user.id))
    doc = get_in_workspace(db, Document, document_id, ctx, "Document")
    if doc.blob_id is None:
        raise HTTPException(status_code=410, detail="The original file has been deleted.")
    scan = db.get(Scan, doc.latest_scan_id) if doc.latest_scan_id else None
    if scan is None or scan.status != "completed":
        raise HTTPException(
            status_code=409, detail="Scan the document and review its findings before exporting."
        )
    running = db.scalar(
        select(Scan.id).where(
            Scan.document_id == doc.id, Scan.status.in_(("queued", "extracting", "detecting"))
        )
    )
    if running:
        raise HTTPException(
            status_code=409, detail="A new scan of this document is running; wait for it to finish."
        )
    counts: dict[str, int] = {
        str(k): int(v)
        for k, v in db.execute(
            select(Finding.status, func.count()).where(Finding.scan_id == scan.id).group_by(Finding.status)
        ).all()
    }
    pending = int(counts.get("pending", 0))
    confirmed = int(counts.get("confirmed", 0))
    if pending and not body.allow_pending:
        raise HTTPException(
            status_code=409,
            detail=f"{pending} finding(s) are still pending review and would NOT be redacted. Review them, "
            "or export anyway to keep them.",
        )
    if server_storage_full(db):
        raise HTTPException(
            status_code=507,
            detail="This server's document storage is full. Try again later or delete exports.",
        )
    usage.consume(db, ctx.workspace_id, "export", s.exports_per_day_per_workspace, "exports")
    style = body.style or ctx.workspace.replacement_style
    warnings: list[str] = []
    if confirmed == 0:
        warnings.append("No findings were confirmed, so nothing was redacted. Metadata is still cleaned.")
    if pending:
        warnings.append(f"{pending} pending finding(s) were not redacted.")
    export = Export(
        workspace_id=ctx.workspace_id,
        document_id=doc.id,
        scan_id=scan.id,
        status="queued",
        format=doc.format,
        filename=jobs.export_filename(doc.filename, doc.format),
        created_by=ctx.user.id,
        warnings=warnings,
        options={
            "style": style,
            "neutralize_formulas": body.neutralize_formulas,
            "remove_authors": body.remove_authors,
        },
    )
    db.add(export)
    db.flush()
    audit.record(
        db,
        "export.created",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="export",
        target_id=export.id,
        details={"confirmed": confirmed, "pending": pending, "style": style},
        ip_address=ctx.ip,
    )
    db.commit()
    jobs.submit("export", export.id)
    db.refresh(export)
    return export_out(export, document=doc)


@router.get("/documents/{document_id}/exports")
def list_document_exports(
    document_id: uuid.UUID, ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    doc = get_in_workspace(db, Document, document_id, ctx, "Document")
    rows = db.scalars(
        select(Export)
        .where(Export.document_id == doc.id, Export.workspace_id == ctx.workspace_id)
        .order_by(Export.created_at.desc())
        .limit(100)
    ).all()
    return [export_out(e, document=doc) for e in rows]


@router.get("/exports")
def export_history(
    ctx: WorkspaceContext = Depends(workspace_context),
    db: Session = Depends(get_db),
    status_filter: str | None = Query(None, alias="status", max_length=20),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=100_000),
) -> dict[str, Any]:
    stmt = (
        select(Export, Document)
        .join(Document, Document.id == Export.document_id)
        .where(Export.workspace_id == ctx.workspace_id)
    )
    if status_filter:
        stmt = stmt.where(Export.status == status_filter)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.execute(stmt.order_by(Export.created_at.desc()).limit(limit).offset(offset)).all()
    return {"total": total, "items": [export_out(e, document=d) for e, d in rows]}


def _export(db: Session, ctx: WorkspaceContext, export_id: uuid.UUID) -> Export:
    return get_in_workspace(db, Export, export_id, ctx, "Export")


@router.get("/exports/{export_id}")
def get_export(
    export_id: uuid.UUID, ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> dict[str, Any]:
    export = _export(db, ctx, export_id)
    return export_out(export, document=db.get(Document, export.document_id))


def _export_bytes(db: Session, ctx: WorkspaceContext, export: Export) -> bytes:
    if export.status != "completed" or export.blob_id is None:
        detail = (
            "This export has expired or was deleted."
            if export.status in ("expired", "completed")
            else (
                "This export is not ready."
                if export.status in RUNNING
                else "This export failed and has no file."
            )
        )
        raise HTTPException(status_code=409 if export.status in RUNNING else 410, detail=detail)
    return get_blob(db, export.blob_id, ctx.workspace_id)


@router.get("/exports/{export_id}/download")
def download_export(
    export_id: uuid.UUID,
    request: Request,
    ctx: WorkspaceContext = Depends(workspace_context),
    db: Session = Depends(get_db),
) -> Response:
    enforce(request, "download", limit=60, window_seconds=60, subject=str(ctx.user.id))
    export = _export(db, ctx, export_id)
    content = _export_bytes(db, ctx, export)
    export.download_count += 1
    audit.record(
        db,
        "export.downloaded",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="export",
        target_id=export.id,
        ip_address=ctx.ip,
    )
    db.commit()
    return Response(
        content=content,
        media_type=FORMATS[export.format]["content_type"],
        headers={"Content-Disposition": content_disposition(export.filename), "Cache-Control": "no-store"},
    )


@router.get("/exports/{export_id}/content")
def export_content(
    export_id: uuid.UUID,
    request: Request,
    ctx: WorkspaceContext = Depends(workspace_context),
    db: Session = Depends(get_db),
    offset: int = Query(0, ge=0, le=1_000_000),
    limit: int = Query(300, ge=1, le=2000),
) -> dict[str, Any]:
    """Text of the redacted file, extracted again from the stored export: what a recipient would see."""
    enforce(request, "preview", limit=120, window_seconds=60, subject=str(ctx.user.id))
    export = _export(db, ctx, export_id)
    content = _export_bytes(db, ctx, export)
    try:
        extracted = sandbox.run("extract", export.format, content, jobs.limits(), [])
    except sandbox.ParserError as exc:
        raise HTTPException(status_code=422, detail=exc.message) from exc
    segs = extracted.segments[offset : offset + limit]
    return {
        "total_segments": len(extracted.segments),
        "offset": offset,
        "truncated": offset + len(segs) < len(extracted.segments),
        "properties": extracted.properties,
        "segments": [
            {
                "id": s.id,
                "label": s.label,
                "text": s.text,
                "kind": s.location.get("kind"),
                "page": s.location.get("page"),
            }
            for s in segs
        ],
    }


@router.get("/exports/{export_id}/pages/{page}")
def export_page(
    export_id: uuid.UUID,
    page: int,
    request: Request,
    zoom: float = Query(1.5, ge=0.5, le=3.0),
    ctx: WorkspaceContext = Depends(workspace_context),
    db: Session = Depends(get_db),
) -> Response:
    enforce(request, "render", limit=240, window_seconds=60, subject=str(ctx.user.id))
    export = _export(db, ctx, export_id)
    if export.format != "pdf":
        raise HTTPException(status_code=400, detail="Page images are available for PDFs only.")
    return render_pdf_page(_export_bytes(db, ctx, export), page, zoom)


@router.delete("/exports/{export_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_export(
    export_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> None:
    export = _export(db, ctx, export_id)
    if export.status in RUNNING:
        raise HTTPException(status_code=409, detail="This export is still running.")
    delete_export_file(db, export)
    export_id_value = export.id
    db.delete(export)
    audit.record(
        db,
        "export.deleted",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="export",
        target_id=export_id_value,
        details={"secure_delete": True},
        ip_address=ctx.ip,
    )
    db.commit()
