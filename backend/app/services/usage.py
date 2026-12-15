"""Per-workspace daily quotas (AI requests), counted atomically in PostgreSQL."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import UsageCounter


def today() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


def used(db: Session, workspace_id: uuid.UUID, kind: str) -> int:
    value = db.scalar(
        select(UsageCounter.count).where(
            UsageCounter.workspace_id == workspace_id, UsageCounter.day == today(), UsageCounter.kind == kind
        )
    )
    return int(value or 0)


def consume(db: Session, workspace_id: uuid.UUID, kind: str, limit: int, label: str) -> None:
    """Increment the counter, or raise 429 when today's limit is reached. Commits with the caller."""
    stmt = (
        insert(UsageCounter)
        .values(id=uuid.uuid4(), workspace_id=workspace_id, day=today(), kind=kind, count=1)
        .on_conflict_do_update(
            constraint="uq_usage_counter",
            set_={"count": UsageCounter.count + 1},
            where=UsageCounter.count < limit,
        )
        .returning(UsageCounter.count)
    )
    if db.execute(stmt).scalar() is None:
        raise HTTPException(
            status_code=429,
            detail=f"This workspace reached its daily limit of {limit} {label}. Try tomorrow.",
        )
