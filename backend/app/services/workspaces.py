"""Workspace creation helpers."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Membership, Role, User, Workspace


def create_workspace(db: Session, owner: User, name: str) -> Workspace:
    s = get_settings()
    workspace = Workspace(
        name=" ".join(name.split())[:120] or "My workspace",
        created_by=owner.id,
        ai_mode="off",
        retention_days=s.default_retention_days,
        export_retention_days=min(s.export_retention_days, s.default_retention_days),
        score_threshold=s.default_score_threshold,
        disabled_entities=[],
        replacement_style="label",
    )
    db.add(workspace)
    db.flush()
    db.add(Membership(workspace_id=workspace.id, user_id=owner.id, role=Role.OWNER.value))
    owner.last_workspace_id = workspace.id
    return workspace
