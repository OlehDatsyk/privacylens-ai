"""Workspaces, privacy settings, members and roles, audit log, usage, and server capabilities."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.providers import provider_status
from app.config import get_settings
from app.db import get_db
from app.deps import WorkspaceContext, get_current_user, not_found, require_role, workspace_context
from app.detection.categories import CATEGORIES, ENTITIES, METHODS, describe_entities
from app.documents.formats import FORMATS, GENERAL_LIMITATIONS
from app.models import AuditEvent, Document, Export, Membership, Role, User, Workspace
from app.ratelimit import client_ip, enforce
from app.schemas import workspace_out
from app.services import audit, usage
from app.services.retention import delete_workspace_files
from app.services.workspaces import create_workspace
from app.storage import workspace_usage_bytes

router = APIRouter(prefix="/api", tags=["workspaces"])

MAX_WORKSPACES_PER_USER = 10
LOW_ROLES = (Role.MEMBER, Role.VIEWER)
AI_CONSENT_TEXT = (
    "I understand that with 'content' mode, text from documents in this workspace (finding values, surrounding "
    "context and redacted document text) is sent to the external AI provider configured on this server, which "
    "processes it under its own terms and retention policy."
)

PRIVACY_FACTS = [
    "Detection runs on this server with Microsoft Presidio and spaCy. No document content is sent anywhere for detection.",
    "Originals, exports and finding text are encrypted at rest with per-file keys (AES-256-GCM / Fernet).",
    "Documents and exports are deleted automatically after the retention period, and can be deleted at any time.",
    "Deletion destroys the per-file encryption key and overwrites file storage (crypto-shredding).",
    "External AI is off by default. It needs a server-side API key and an admin's explicit choice per workspace.",
    "Application logs never contain document text, finding values, file names or credentials.",
    "PrivacyLens does not use your documents to train any model. AI providers process requests under their own API terms; check them before enabling AI.",
]


class WorkspaceIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class PrivacySettingsIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    ai_mode: Literal["off", "metadata", "content"] | None = None
    ai_consent: bool | None = None
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    export_retention_days: int | None = Field(default=None, ge=1, le=3650)
    score_threshold: float | None = Field(default=None, ge=0.1, le=0.95)
    disabled_entities: list[str] | None = Field(default=None, max_length=100)
    replacement_style: Literal["label", "redacted", "mask"] | None = None


class MemberIn(BaseModel):
    email: EmailStr
    role: Role = Role.MEMBER


class RoleIn(BaseModel):
    role: Role


@router.get("/meta")
def meta() -> dict[str, Any]:
    """Public capabilities, limits and privacy facts of this server. Never includes keys or connection details."""
    from app.detection.engine import engine_info

    s = get_settings()
    info = engine_info()
    ai = provider_status()
    return {
        "formats": [{"format": k, **v} for k, v in FORMATS.items()],
        "general_limitations": GENERAL_LIMITATIONS,
        "entities": describe_entities(),
        "categories": CATEGORIES,
        "methods": METHODS,
        "detection": {
            "mode": info.mode,
            "ner": info.ner,
            "model": info.model,
            "default_threshold": s.default_score_threshold,
        },
        "ai": {**ai, "content_allowed": s.ai_allow_document_content, "consent_text": AI_CONSENT_TEXT},
        "privacy": PRIVACY_FACTS,
        "storage": {
            "backend": s.storage_backend,
            "encryption": "AES-256-GCM per file, keys wrapped by DATA_ENCRYPTION_KEY",
        },
        "malware_scanner": s.malware_scanner,
        "parser_isolation": s.parser_isolation,
        "limits": {
            "max_upload_bytes": s.max_upload_bytes,
            "max_pdf_pages": s.max_pdf_pages,
            "max_spreadsheet_cells": s.max_spreadsheet_cells,
            "max_documents_per_workspace": s.max_documents_per_workspace,
            "max_storage_bytes_per_workspace": s.max_storage_bytes_per_workspace,
            "scans_per_day": s.scans_per_day_per_workspace,
            "exports_per_day": s.exports_per_day_per_workspace,
            "ai_requests_per_day": s.ai_requests_per_day_per_workspace,
            "default_retention_days": s.default_retention_days,
        },
    }


@router.get("/workspaces")
def list_workspaces(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(Workspace, Membership.role)
        .join(Membership, Membership.workspace_id == Workspace.id)
        .where(Membership.user_id == user.id)
        .order_by(Workspace.created_at)
    ).all()
    return [workspace_out(w, role) for w, role in rows]


@router.post("/workspaces", status_code=status.HTTP_201_CREATED)
def new_workspace(
    body: WorkspaceIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    owned = db.scalar(
        select(func.count()).where(Membership.user_id == user.id, Membership.role == Role.OWNER.value)
    )
    if (owned or 0) >= MAX_WORKSPACES_PER_USER:
        raise HTTPException(
            status_code=409, detail=f"You can own at most {MAX_WORKSPACES_PER_USER} workspaces."
        )
    ws = create_workspace(db, user, body.name)
    audit.record(db, "workspace.created", workspace_id=ws.id, user_id=user.id, ip_address=client_ip(request))
    db.commit()
    return workspace_out(ws, Role.OWNER.value)


@router.get("/workspaces/{workspace_id}")
def get_workspace(
    ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> dict[str, Any]:
    ctx.user.last_workspace_id = ctx.workspace_id
    db.commit()
    return {**workspace_out(ctx.workspace, ctx.role.value), "usage": usage_summary(db, ctx.workspace_id)}


@router.patch("/workspaces/{workspace_id}")
def update_workspace(
    body: PrivacySettingsIn,
    ctx: WorkspaceContext = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = get_settings()
    ws = ctx.workspace
    changes: dict[str, Any] = {}
    if body.name is not None:
        ws.name = " ".join(body.name.split())[:120]
        changes["name"] = True
    if body.ai_mode is not None and body.ai_mode != ws.ai_mode:
        if body.ai_mode == "content":
            if not s.ai_allow_document_content:
                raise HTTPException(
                    status_code=409,
                    detail="This server does not allow sending document content to AI providers "
                    "(AI_ALLOW_DOCUMENT_CONTENT=false).",
                )
            if body.ai_consent is not True:
                raise HTTPException(
                    status_code=422,
                    detail="Enabling content mode requires explicit consent (ai_consent=true).",
                )
            ws.ai_consent_at, ws.ai_consent_by = datetime.now(UTC), ctx.user.id
        elif body.ai_mode == "off":
            ws.ai_consent_at, ws.ai_consent_by = None, None
        changes["ai_mode"] = {"from": ws.ai_mode, "to": body.ai_mode}
        ws.ai_mode = body.ai_mode
    if body.retention_days is not None and body.retention_days != ws.retention_days:
        changes["retention_days"] = {"from": ws.retention_days, "to": body.retention_days}
        ws.retention_days = body.retention_days
        # Apply the new period to existing documents (shorter periods take effect at the next sweep).
        for doc in db.scalars(select(Document).where(Document.workspace_id == ws.id)):
            doc.expires_at = doc.created_at + timedelta(days=body.retention_days)
    if body.export_retention_days is not None:
        changes["export_retention_days"] = body.export_retention_days
        ws.export_retention_days = body.export_retention_days
    if ws.export_retention_days > ws.retention_days:
        ws.export_retention_days = ws.retention_days
    if "retention_days" in changes or "export_retention_days" in changes:
        # Existing exports follow the new period too, and never outlive their document.
        db.flush()  # document expiry dates changed above must be visible to the query below
        rows = db.execute(
            select(Export, Document.expires_at)
            .join(Document, Document.id == Export.document_id)
            .where(Export.workspace_id == ws.id, Export.expires_at.is_not(None))
        ).all()
        for export, document_expires in rows:
            expires = export.created_at + timedelta(days=ws.export_retention_days)
            export.expires_at = min(expires, document_expires) if document_expires else expires
    if body.score_threshold is not None:
        changes["score_threshold"] = body.score_threshold
        ws.score_threshold = round(body.score_threshold, 2)
    if body.disabled_entities is not None:
        unknown = [e for e in body.disabled_entities if e not in ENTITIES]
        if unknown:
            raise HTTPException(status_code=422, detail=f"Unknown entity types: {', '.join(unknown[:5])}")
        ws.disabled_entities = sorted(set(body.disabled_entities))
        changes["disabled_entities"] = ws.disabled_entities
    if body.replacement_style is not None:
        ws.replacement_style = body.replacement_style
        changes["replacement_style"] = body.replacement_style
    audit.record(
        db,
        "workspace.privacy_settings_updated",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        details=changes,
        ip_address=ctx.ip,
    )
    db.commit()
    return workspace_out(ws, ctx.role.value)


@router.delete("/workspaces/{workspace_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_workspace(
    ctx: WorkspaceContext = Depends(require_role(Role.OWNER)), db: Session = Depends(get_db)
) -> None:
    files = delete_workspace_files(db, ctx.workspace_id)
    audit.record(
        db,
        "workspace.deleted",
        user_id=ctx.user.id,
        details={"workspace_id": str(ctx.workspace_id), "files_deleted": files},
        ip_address=ctx.ip,
    )
    db.delete(ctx.workspace)
    db.commit()


# --------------------------------------------------------------------------- members


def _members(db: Session, workspace_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.workspace_id == workspace_id)
        .order_by(Membership.created_at)
    ).all()
    return [
        {
            "id": m.id,
            "user_id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "role": m.role,
            "created_at": m.created_at,
        }
        for m, u in rows
    ]


@router.get("/workspaces/{workspace_id}/members")
def list_members(
    ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    return _members(db, ctx.workspace_id)


@router.post("/workspaces/{workspace_id}/members", status_code=status.HTTP_201_CREATED)
def add_member(
    body: MemberIn,
    request: Request,
    ctx: WorkspaceContext = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    enforce(request, "add-member", limit=30, window_seconds=3600, subject=str(ctx.user.id))
    if body.role not in LOW_ROLES and not ctx.at_least(Role.OWNER):
        raise HTTPException(status_code=403, detail="Only an owner can add admins or owners.")
    count = db.scalar(select(func.count()).where(Membership.workspace_id == ctx.workspace_id)) or 0
    if count >= get_settings().max_members_per_workspace:
        raise HTTPException(status_code=409, detail="This workspace reached its member limit.")
    user = db.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    if user is None:
        raise HTTPException(
            status_code=404,
            detail="No PrivacyLens account uses that email. Ask the person to register first.",
        )
    if db.scalar(
        select(Membership.id).where(
            Membership.workspace_id == ctx.workspace_id, Membership.user_id == user.id
        )
    ):
        raise HTTPException(status_code=409, detail="That person is already a member.")
    db.add(Membership(workspace_id=ctx.workspace_id, user_id=user.id, role=body.role.value))
    audit.record(
        db,
        "member.added",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="user",
        target_id=user.id,
        details={"role": body.role.value},
        ip_address=ctx.ip,
    )
    db.commit()
    return _members(db, ctx.workspace_id)


def _get_membership(db: Session, ctx: WorkspaceContext, membership_id: uuid.UUID) -> Membership:
    m = db.scalar(
        select(Membership).where(Membership.id == membership_id, Membership.workspace_id == ctx.workspace_id)
    )
    if m is None:
        raise not_found("Member")
    return m


def _owner_count(db: Session, workspace_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count()).where(
                Membership.workspace_id == workspace_id, Membership.role == Role.OWNER.value
            )
        )
        or 0
    )


@router.patch("/workspaces/{workspace_id}/members/{membership_id}")
def change_role(
    membership_id: uuid.UUID,
    body: RoleIn,
    ctx: WorkspaceContext = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    m = _get_membership(db, ctx, membership_id)
    if not ctx.at_least(Role.OWNER) and (m.role not in LOW_ROLES or body.role not in LOW_ROLES):
        raise HTTPException(status_code=403, detail="Only an owner can change admin or owner roles.")
    if m.role == Role.OWNER.value and body.role != Role.OWNER and _owner_count(db, ctx.workspace_id) <= 1:
        raise HTTPException(status_code=409, detail="A workspace must keep at least one owner.")
    old = m.role
    m.role = body.role.value
    audit.record(
        db,
        "member.role_changed",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="user",
        target_id=m.user_id,
        details={"from": old, "to": m.role},
        ip_address=ctx.ip,
    )
    db.commit()
    return _members(db, ctx.workspace_id)


@router.delete("/workspaces/{workspace_id}/members/{membership_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    membership_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(workspace_context),
    db: Session = Depends(get_db),
) -> None:
    m = _get_membership(db, ctx, membership_id)
    if m.user_id != ctx.user.id:
        if not ctx.at_least(Role.ADMIN):
            raise HTTPException(status_code=403, detail="This action requires the Admin role or higher.")
        if m.role not in LOW_ROLES and not ctx.at_least(Role.OWNER):
            raise HTTPException(status_code=403, detail="Only an owner can remove admins or owners.")
    if m.role == Role.OWNER.value and _owner_count(db, ctx.workspace_id) <= 1:
        raise HTTPException(status_code=409, detail="A workspace must keep at least one owner.")
    audit.record(
        db,
        "member.removed",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="user",
        target_id=m.user_id,
        ip_address=ctx.ip,
    )
    db.delete(m)
    db.commit()


# --------------------------------------------------------------------------- audit and usage


@router.get("/workspaces/{workspace_id}/audit")
def audit_log(
    ctx: WorkspaceContext = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=100_000),
) -> dict[str, Any]:
    total = db.scalar(select(func.count()).where(AuditEvent.workspace_id == ctx.workspace_id)) or 0
    rows = db.execute(
        select(AuditEvent, User.email)
        .outerjoin(User, User.id == AuditEvent.user_id)
        .where(AuditEvent.workspace_id == ctx.workspace_id)
        .order_by(AuditEvent.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return {
        "total": total,
        "items": [
            {
                "id": e.id,
                "action": e.action,
                "actor": email,
                "target_type": e.target_type,
                "target_id": e.target_id,
                "details": e.details,
                "ip_address": e.ip_address,
                "created_at": e.created_at,
            }
            for e, email in rows
        ],
    }


@router.get("/workspaces/{workspace_id}/usage")
def get_usage(
    ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return usage_summary(db, ctx.workspace_id)


def usage_summary(db: Session, workspace_id: uuid.UUID) -> dict[str, Any]:
    s = get_settings()
    documents = db.scalar(select(func.count()).where(Document.workspace_id == workspace_id)) or 0
    return {
        "documents": documents,
        "max_documents": s.max_documents_per_workspace,
        "storage_bytes": workspace_usage_bytes(db, workspace_id),
        "max_storage_bytes": s.max_storage_bytes_per_workspace,
        "scans_today": usage.used(db, workspace_id, "scan"),
        "scans_per_day": s.scans_per_day_per_workspace,
        "exports_today": usage.used(db, workspace_id, "export"),
        "exports_per_day": s.exports_per_day_per_workspace,
        "ai_requests_today": usage.used(db, workspace_id, "ai"),
        "ai_requests_per_day": s.ai_requests_per_day_per_workspace,
    }
