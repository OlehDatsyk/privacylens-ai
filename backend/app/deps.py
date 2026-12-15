"""Request dependencies: authentication, workspace membership and RBAC.

Every tenant-scoped route lives under ``/api/workspaces/{workspace_id}/...`` and depends on ``workspace_context``,
which verifies membership on every request. Every lookup of a child object filters by ``workspace_id`` as well as
its id: an id from another workspace yields 404, never the object (IDOR protection).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TypeVar

import jwt
from fastapi import Depends, HTTPException, Path, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import ROLE_RANK, Membership, Role, User, Workspace
from app.ratelimit import client_ip
from app.security import decode_token

_bearer = HTTPBearer(auto_error=False)
T = TypeVar("T")


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, detail=detail, headers={"WWW-Authenticate": "Bearer"}
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    try:
        payload = decode_token(credentials.credentials, "access")
        user_id = uuid.UUID(str(payload["sub"]))
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise _unauthorized("Invalid or expired token") from exc
    user = db.get(User, user_id)
    if user is None or not user.is_active or payload.get("tv") != user.token_version:
        raise _unauthorized("Invalid or expired token")
    return user


@dataclass
class WorkspaceContext:
    workspace: Workspace
    membership: Membership
    user: User
    ip: str

    @property
    def role(self) -> Role:
        return Role(self.membership.role)

    @property
    def workspace_id(self) -> uuid.UUID:
        return self.workspace.id

    def at_least(self, role: Role) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[role]

    def require(self, role: Role) -> None:
        if not self.at_least(role):
            raise forbidden(role)


def workspace_context(
    request: Request,
    workspace_id: uuid.UUID = Path(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> WorkspaceContext:
    row = db.execute(
        select(Membership, Workspace)
        .join(Workspace, Workspace.id == Membership.workspace_id)
        .where(Membership.workspace_id == workspace_id, Membership.user_id == user.id)
    ).first()
    if row is None:
        # Same response whether the workspace exists or not.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workspace not found")
    membership, workspace = row
    return WorkspaceContext(workspace=workspace, membership=membership, user=user, ip=client_ip(request))


ROLE_LABEL = {Role.VIEWER: "Viewer", Role.MEMBER: "Member", Role.ADMIN: "Admin", Role.OWNER: "Owner"}


def forbidden(minimum: Role) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"This action requires the {ROLE_LABEL[minimum]} role or higher.",
    )


def require_role(minimum: Role) -> Callable[..., WorkspaceContext]:
    def dependency(ctx: WorkspaceContext = Depends(workspace_context)) -> WorkspaceContext:
        if not ctx.at_least(minimum):
            raise forbidden(minimum)
        return ctx

    return dependency


def not_found(kind: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"{kind} not found")


def get_in_workspace[T](db: Session, model: type[T], object_id: Any, ctx: WorkspaceContext, kind: str) -> T:
    """Load a workspace-owned row or raise 404. Never returns another workspace's object."""
    obj: Any = db.scalar(
        select(model).where(
            model.id == object_id,  # type: ignore[attr-defined]
            model.workspace_id == ctx.workspace_id,  # type: ignore[attr-defined]
        )
    )
    if obj is None:
        raise not_found(kind)
    return obj
