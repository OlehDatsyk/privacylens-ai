"""Documents: upload, library, detail, deletion, original download, scans, content preview and page images.

Uploads are sent as the raw request body (``Content-Type: application/octet-stream``) with the file name in the
``X-Filename`` header (URI-encoded). That keeps file names out of URLs and access logs, and the bytes are held in
memory only (no multipart temp files) until they are encrypted and stored.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.deps import WorkspaceContext, get_in_workspace, require_role, workspace_context
from app.documents import sandbox
from app.documents.formats import ValidationError, sanitize_filename, validate_upload
from app.models import Document, Export, Finding, Role, Scan
from app.ratelimit import enforce
from app.schemas import document_out, scan_out
from app.services import audit, jobs, usage
from app.services.malware import MalwareRejected
from app.services.malware import scan as malware_scan
from app.services.retention import delete_document
from app.storage import get_blob, put_blob, server_storage_full, workspace_usage_bytes

router = APIRouter(prefix="/api/workspaces/{workspace_id}", tags=["documents"])

PREVIEW_MAX_CHARS = 400_000


def content_disposition(filename: str) -> str:
    ascii_name = filename.encode("ascii", "ignore").decode() or "document"
    ascii_name = ascii_name.replace('"', "").replace("\\", "")
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename)}"


async def read_body(request: Request, limit: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(
                status_code=413, detail=f"The file is larger than the {limit // (1024 * 1024)} MB limit."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def counts_for(db: Session, scan_id: uuid.UUID | None) -> dict[str, int]:
    if scan_id is None:
        return {}
    rows = db.execute(
        select(Finding.status, func.count()).where(Finding.scan_id == scan_id).group_by(Finding.status)
    ).all()
    out = {"pending": 0, "confirmed": 0, "rejected": 0, "ignored": 0}
    out.update({s: int(n) for s, n in rows})
    out["total"] = sum(out[k] for k in ("pending", "confirmed", "rejected", "ignored"))
    return out


def start_scan(db: Session, ctx: WorkspaceContext, doc: Document) -> Scan:
    s = get_settings()
    usage.consume(db, ctx.workspace_id, "scan", s.scans_per_day_per_workspace, "scans")
    scan = Scan(
        workspace_id=ctx.workspace_id,
        document_id=doc.id,
        status="queued",
        score_threshold=ctx.workspace.score_threshold,
        created_by=ctx.user.id,
    )
    db.add(scan)
    doc.status = "scanning"
    db.flush()
    return scan


# --------------------------------------------------------------------------- upload and library


@router.post("/documents", status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    auto_scan: bool = Query(True),
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = get_settings()
    enforce(
        request,
        "upload",
        limit=s.uploads_per_hour_per_workspace,
        window_seconds=3600,
        subject=str(ctx.workspace_id),
    )
    raw_name = request.headers.get("x-filename", "")
    filename = sanitize_filename(unquote(raw_name)[:400])
    if not raw_name:
        raise HTTPException(status_code=422, detail="The X-Filename header is required.")
    content = await read_body(request, s.max_upload_bytes)
    # Validation, encryption and storage are blocking: run them off the event loop.
    return await run_in_threadpool(_store_upload, ctx, db, filename, content, auto_scan)


def _store_upload(
    ctx: WorkspaceContext, db: Session, filename: str, content: bytes, auto_scan: bool
) -> dict[str, Any]:
    s = get_settings()
    try:
        validated = validate_upload(filename, content)
    except ValidationError as exc:
        audit.record(
            db,
            "document.upload_rejected",
            workspace_id=ctx.workspace_id,
            user_id=ctx.user.id,
            details={"reason": "validation", "size_bytes": len(content)},
            ip_address=ctx.ip,
        )
        db.commit()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    count = db.scalar(select(func.count()).where(Document.workspace_id == ctx.workspace_id)) or 0
    if count >= s.max_documents_per_workspace:
        raise HTTPException(
            status_code=409, detail="This workspace reached its document limit. Delete documents first."
        )
    if workspace_usage_bytes(db, ctx.workspace_id) + len(content) > s.max_storage_bytes_per_workspace:
        raise HTTPException(
            status_code=409, detail="This workspace reached its storage limit. Delete documents first."
        )
    if server_storage_full(db, len(content)):
        raise HTTPException(
            status_code=507,
            detail="This server's document storage is full. Try again later or delete documents.",
        )
    try:
        malware = malware_scan(content)
    except MalwareRejected as exc:
        audit.record(
            db,
            "document.upload_rejected",
            workspace_id=ctx.workspace_id,
            user_id=ctx.user.id,
            details={"reason": "malware_scanner"},
            ip_address=ctx.ip,
        )
        db.commit()
        raise HTTPException(status_code=422, detail=exc.message) from exc
    blob = put_blob(db, ctx.workspace_id, content)
    now = datetime.now(UTC)
    doc = Document(
        workspace_id=ctx.workspace_id,
        filename=filename,
        format=validated.format,
        content_type=validated.content_type,
        size_bytes=len(content),
        sha256=hashlib.sha256(content).hexdigest(),
        blob_id=blob.id,
        status="uploaded",
        properties=validated.properties,
        warnings=validated.warnings,
        malware_scan=malware.status,
        created_by=ctx.user.id,
        created_at=now,
        expires_at=now + timedelta(days=ctx.workspace.retention_days),
    )
    db.add(doc)
    db.flush()
    del content
    audit.record(
        db,
        "document.uploaded",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        details={"format": doc.format, "size_bytes": doc.size_bytes},
        ip_address=ctx.ip,
    )
    scan = start_scan(db, ctx, doc) if auto_scan else None
    db.commit()
    if scan is not None:
        jobs.submit("scan", scan.id)
        db.refresh(doc)
        db.refresh(scan)
    return document_out(doc, scan=scan, counts=counts_for(db, doc.latest_scan_id))


@router.get("/documents")
def list_documents(
    ctx: WorkspaceContext = Depends(workspace_context),
    db: Session = Depends(get_db),
    q: str | None = Query(None, max_length=100),
    format: str | None = Query(None, pattern="^(pdf|docx|xlsx|csv|txt)$"),
    status_filter: str | None = Query(None, alias="status", pattern="^(uploaded|scanning|scanned|failed)$"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=100_000),
) -> dict[str, Any]:
    stmt = select(Document).where(Document.workspace_id == ctx.workspace_id)
    if q:
        stmt = stmt.where(Document.filename.ilike(f"%{q.replace('%', '').replace('_', '')}%"))
    if format:
        stmt = stmt.where(Document.format == format)
    if status_filter:
        stmt = stmt.where(Document.status == status_filter)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    docs = db.scalars(stmt.order_by(Document.created_at.desc()).limit(limit).offset(offset)).all()
    scan_ids = [d.latest_scan_id for d in docs if d.latest_scan_id]
    counts: dict[uuid.UUID, dict[str, int]] = {}
    if scan_ids:
        for scan_id, st, n in db.execute(
            select(Finding.scan_id, Finding.status, func.count())
            .where(Finding.scan_id.in_(scan_ids))
            .group_by(Finding.scan_id, Finding.status)
        ):
            counts.setdefault(scan_id, {"pending": 0, "confirmed": 0, "rejected": 0, "ignored": 0})[st] = int(
                n
            )
    for c in counts.values():
        c["total"] = sum(c.values())
    running = {
        s.document_id: s
        for s in db.scalars(
            select(Scan).where(
                Scan.workspace_id == ctx.workspace_id,
                Scan.document_id.in_([d.id for d in docs]),
                Scan.status.in_(("queued", "extracting", "detecting")),
            )
        )
    }
    return {
        "total": total,
        "items": [
            document_out(
                d, scan=running.get(d.id), counts=counts.get(d.latest_scan_id) if d.latest_scan_id else {}
            )
            for d in docs
        ],
    }


def _doc(db: Session, ctx: WorkspaceContext, document_id: uuid.UUID) -> Document:
    return get_in_workspace(db, Document, document_id, ctx, "Document")


@router.get("/documents/{document_id}")
def get_document(
    document_id: uuid.UUID, ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> dict[str, Any]:
    doc = _doc(db, ctx, document_id)
    latest = db.scalar(
        select(Scan)
        .where(Scan.document_id == doc.id, Scan.workspace_id == ctx.workspace_id)
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    out = document_out(doc, scan=latest, counts=counts_for(db, doc.latest_scan_id))
    out["exports"] = db.scalar(select(func.count()).where(Export.document_id == doc.id)) or 0
    return out


@router.delete("/documents/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_document(
    document_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> None:
    doc = _doc(db, ctx, document_id)
    doc_id = doc.id
    delete_document(db, doc)
    audit.record(
        db,
        "document.deleted",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc_id,
        details={"secure_delete": True},
        ip_address=ctx.ip,
    )
    db.commit()


@router.get("/documents/{document_id}/original")
def download_original(
    document_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> Response:
    doc = _doc(db, ctx, document_id)
    if doc.blob_id is None:
        raise HTTPException(status_code=410, detail="The original file has been deleted.")
    content = get_blob(db, doc.blob_id, ctx.workspace_id)
    audit.record(
        db,
        "document.original_downloaded",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        ip_address=ctx.ip,
    )
    db.commit()
    return Response(
        content=content,
        media_type=doc.content_type or "application/octet-stream",
        headers={"Content-Disposition": content_disposition(doc.filename)},
    )


# --------------------------------------------------------------------------- scans


@router.post("/documents/{document_id}/scans", status_code=status.HTTP_202_ACCEPTED)
def rescan(
    document_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    doc = _doc(db, ctx, document_id)
    if doc.blob_id is None:
        raise HTTPException(status_code=410, detail="The original file has been deleted.")
    running = db.scalar(
        select(Scan.id).where(
            Scan.document_id == doc.id, Scan.status.in_(("queued", "extracting", "detecting"))
        )
    )
    if running:
        raise HTTPException(status_code=409, detail="A scan of this document is already running.")
    scan = start_scan(db, ctx, doc)
    audit.record(
        db,
        "scan.started",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        ip_address=ctx.ip,
    )
    db.commit()
    jobs.submit("scan", scan.id)
    db.refresh(scan)
    return scan_out(scan) or {}


@router.get("/documents/{document_id}/scans")
def list_scans(
    document_id: uuid.UUID, ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    doc = _doc(db, ctx, document_id)
    scans = db.scalars(
        select(Scan)
        .where(Scan.document_id == doc.id, Scan.workspace_id == ctx.workspace_id)
        .order_by(Scan.created_at.desc())
        .limit(50)
    ).all()
    return [scan_out(s) or {} for s in scans]


@router.get("/scans/{scan_id}")
def get_scan(
    scan_id: uuid.UUID, ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return scan_out(get_in_workspace(db, Scan, scan_id, ctx, "Scan")) or {}


# --------------------------------------------------------------------------- content preview


def _extract_for_preview(db: Session, ctx: WorkspaceContext, doc: Document) -> Any:
    if doc.blob_id is None:
        raise HTTPException(status_code=410, detail="The original file has been deleted.")
    content = get_blob(db, doc.blob_id, ctx.workspace_id)
    try:
        return sandbox.run("extract", doc.format, content, jobs.limits(), [])
    except sandbox.ParserError as exc:
        raise HTTPException(status_code=422, detail=exc.message) from exc


@router.get("/documents/{document_id}/content")
def document_content(
    document_id: uuid.UUID,
    request: Request,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
    offset: int = Query(0, ge=0, le=1_000_000),
    limit: int = Query(300, ge=1, le=2000),
) -> dict[str, Any]:
    """Extracted text of the original with finding positions, for the review preview and redaction editor."""
    enforce(request, "preview", limit=120, window_seconds=60, subject=str(ctx.user.id))
    doc = _doc(db, ctx, document_id)
    extracted = _extract_for_preview(db, ctx, doc)
    findings: dict[str, list[dict[str, Any]]] = {}
    if doc.latest_scan_id:
        for f in db.scalars(select(Finding).where(Finding.scan_id == doc.latest_scan_id)):
            loc = f.location or {}
            if loc.get("segment") is not None and loc.get("start") is not None:
                findings.setdefault(str(loc["segment"]), []).append(
                    {
                        "id": str(f.id),
                        "start": loc["start"],
                        "end": loc["end"],
                        "status": f.status,
                        "entity_type": f.entity_type,
                        "category": f.category,
                    }
                )
    segments = extracted.segments[offset : offset + limit]
    out: list[dict[str, Any]] = []
    chars = 0
    for seg in segments:
        if chars > PREVIEW_MAX_CHARS:
            break
        chars += len(seg.text)
        out.append(
            {
                "id": seg.id,
                "label": seg.label,
                "text": seg.text,
                "kind": seg.location.get("kind"),
                "page": seg.location.get("page"),
                "removed_on_export": seg.removed_on_export,
                "findings": sorted(findings.get(seg.id, []), key=lambda x: x["start"]),
            }
        )
    audit.record(
        db,
        "document.content_viewed",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        ip_address=ctx.ip,
    )
    db.commit()
    return {
        "total_segments": len(extracted.segments),
        "offset": offset,
        "segments": out,
        "truncated": offset + len(out) < len(extracted.segments),
    }


def render_pdf_page(content: bytes, page: int, zoom: float) -> Response:
    try:
        png, width, height = sandbox.run("render_page", content, page, zoom, timeout=60)
    except sandbox.ParserError as exc:
        raise HTTPException(status_code=422, detail=exc.message) from exc
    return Response(
        content=png,
        media_type="image/png",
        headers={"X-Page-Width": f"{width:.2f}", "X-Page-Height": f"{height:.2f}"},
    )


@router.get("/documents/{document_id}/pages/{page}")
def document_page(
    document_id: uuid.UUID,
    page: int,
    request: Request,
    zoom: float = Query(1.5, ge=0.5, le=3.0),
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> Response:
    enforce(request, "render", limit=240, window_seconds=60, subject=str(ctx.user.id))
    doc = _doc(db, ctx, document_id)
    if doc.format != "pdf":
        raise HTTPException(status_code=400, detail="Page images are available for PDFs only.")
    if doc.blob_id is None:
        raise HTTPException(status_code=410, detail="The original file has been deleted.")
    pages = int((doc.properties or {}).get("pages") or 0)
    if pages and not 0 <= page < pages:
        raise HTTPException(status_code=404, detail="Page not found")
    return render_pdf_page(get_blob(db, doc.blob_id, ctx.workspace_id), page, zoom)
