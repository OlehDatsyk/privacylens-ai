"""Audit logging. Events are written in the caller's transaction so they commit atomically."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditEvent
from app.services.log_redaction import redact


def record(
    db: Session,
    action: str,
    *,
    workspace_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    target_type: str = "",
    target_id: uuid.UUID | str | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str = "",
) -> None:
    db.add(
        AuditEvent(
            workspace_id=workspace_id,
            user_id=user_id,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id else "",
            details=redact(details or {}),
            ip_address=ip_address[:64],
        )
    )
