"""Workspace custom recognizers: admin-defined regular expressions (employee IDs, case numbers, internal codes).

Patterns are untrusted too: they are length-limited, compiled, checked for constructs that commonly cause
catastrophic backtracking, and only ever executed inside the isolated parser process with a time budget.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.deps import WorkspaceContext, get_in_workspace, require_role, workspace_context
from app.detection.categories import CATEGORIES, ENTITIES
from app.documents import sandbox
from app.models import CustomRecognizer, Role
from app.ratelimit import enforce
from app.schemas import recognizer_out
from app.services import audit

router = APIRouter(prefix="/api/workspaces/{workspace_id}/recognizers", tags=["recognizers"])

# Nested quantifiers such as (a+)+, (\w*)*, (x|xy)+ ... and back-references are the usual ReDoS culprits.
_NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*[+*{]")
_ALTERNATION_REPEAT = re.compile(r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*[+*{]")
_BACKREF = re.compile(r"\\[1-9]|\(\?P=")


def check_pattern(pattern: str) -> re.Pattern[str]:
    if _BACKREF.search(pattern):
        raise ValueError("Back-references are not allowed.")
    if _NESTED.search(pattern) or _ALTERNATION_REPEAT.search(pattern):
        raise ValueError(
            "Nested or repeated groups (like (a+)+ or (a|b)*) can make matching extremely slow. Simplify the pattern."
        )
    if pattern.count(".*") + pattern.count(".+") > 2:
        raise ValueError("Too many unbounded wildcards (.* / .+). Use bounded repeats such as .{0,20}.")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression: {exc.msg}.") from exc
    if compiled.match(""):
        raise ValueError("The pattern matches empty text. Make at least one part required.")
    if compiled.groups > 10:
        raise ValueError("Too many groups (maximum 10).")
    return compiled


class RecognizerIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    entity_type: str = Field(pattern=r"^[A-Z][A-Z0-9_]{2,39}$")
    pattern: str = Field(min_length=2, max_length=500)
    score: float = Field(default=0.7, ge=0.05, le=1.0)
    context_words: list[str] = Field(default_factory=list, max_length=20)
    category: str = Field(default="custom")
    enabled: bool = True

    @field_validator("entity_type")
    @classmethod
    def _not_builtin(cls, value: str) -> str:
        if value in ENTITIES:
            raise ValueError("That entity type is built in. Choose another name, for example EMPLOYEE_ID.")
        return value

    @field_validator("pattern")
    @classmethod
    def _pattern(cls, value: str) -> str:
        check_pattern(value)
        return value

    @field_validator("category")
    @classmethod
    def _category(cls, value: str) -> str:
        if value not in CATEGORIES:
            raise ValueError("Unknown category.")
        return value

    @field_validator("context_words")
    @classmethod
    def _words(cls, value: list[str]) -> list[str]:
        return [w.strip()[:40] for w in value if w.strip()]


class RecognizerPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    pattern: str | None = Field(default=None, min_length=2, max_length=500)
    score: float | None = Field(default=None, ge=0.05, le=1.0)
    context_words: list[str] | None = Field(default=None, max_length=20)
    category: str | None = None
    enabled: bool | None = None

    @field_validator("pattern")
    @classmethod
    def _pattern(cls, value: str | None) -> str | None:
        if value is not None:
            check_pattern(value)
        return value

    @field_validator("category")
    @classmethod
    def _category(cls, value: str | None) -> str | None:
        if value is not None and value not in CATEGORIES:
            raise ValueError("Unknown category.")
        return value


class TestIn(BaseModel):
    pattern: str = Field(min_length=2, max_length=500)
    sample: str = Field(min_length=1, max_length=5000)

    @field_validator("pattern")
    @classmethod
    def _pattern(cls, value: str) -> str:
        check_pattern(value)
        return value


@router.get("")
def list_recognizers(
    ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(CustomRecognizer)
        .where(CustomRecognizer.workspace_id == ctx.workspace_id)
        .order_by(CustomRecognizer.name)
    ).all()
    return [recognizer_out(r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_recognizer(
    body: RecognizerIn,
    ctx: WorkspaceContext = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    count = db.scalar(select(func.count()).where(CustomRecognizer.workspace_id == ctx.workspace_id)) or 0
    if count >= get_settings().max_custom_recognizers_per_workspace:
        raise HTTPException(
            status_code=409, detail="This workspace has reached its limit of custom recognizers."
        )
    r = CustomRecognizer(workspace_id=ctx.workspace_id, created_by=ctx.user.id, **body.model_dump())
    db.add(r)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="A recognizer with this entity type already exists."
        ) from exc
    audit.record(
        db,
        "recognizer.created",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="recognizer",
        target_id=r.id,
        details={"entity_type": r.entity_type},
        ip_address=ctx.ip,
    )
    db.commit()
    return recognizer_out(r)


@router.patch("/{recognizer_id}")
def update_recognizer(
    recognizer_id: uuid.UUID,
    body: RecognizerPatch,
    ctx: WorkspaceContext = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    r = get_in_workspace(db, CustomRecognizer, recognizer_id, ctx, "Recognizer")
    for key, value in body.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(r, key, value)
    audit.record(
        db,
        "recognizer.updated",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="recognizer",
        target_id=r.id,
        details={"fields": sorted(body.model_fields_set)},
        ip_address=ctx.ip,
    )
    db.commit()
    return recognizer_out(r)


@router.delete("/{recognizer_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_recognizer(
    recognizer_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_role(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> None:
    r = get_in_workspace(db, CustomRecognizer, recognizer_id, ctx, "Recognizer")
    rid = r.id
    db.delete(r)
    audit.record(
        db,
        "recognizer.deleted",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="recognizer",
        target_id=rid,
        ip_address=ctx.ip,
    )
    db.commit()


@router.post("/test")
def test_pattern(
    body: TestIn, request: Request, ctx: WorkspaceContext = Depends(require_role(Role.MEMBER))
) -> dict[str, Any]:
    """Run a pattern against sample text (always in a separate process, 10-second limit). Nothing is stored."""
    enforce(request, "pattern-test", limit=30, window_seconds=60, subject=str(ctx.user.id))
    try:
        matches = sandbox.run("match", body.pattern, body.sample, timeout=10, isolate=True)
    except sandbox.ParserError as exc:
        detail = (
            "The pattern took too long on the sample text; simplify it."
            if exc.kind == "timeout"
            else exc.message
        )
        raise HTTPException(status_code=422, detail=detail) from exc
    return {
        "matches": [{"start": s, "end": e, "text": body.sample[s:e]} for s, e in matches],
        "count": len(matches),
    }
