"""Registration, login (with lockout), refresh-token rotation, logout and profile."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.deps import get_current_user
from app.models import AuthSession, Membership, Role, User, Workspace
from app.ratelimit import client_ip, enforce
from app.schemas import TokenOut, UserOut, user_out, workspace_out
from app.security import (
    create_access_token,
    hash_password,
    hash_token,
    new_opaque_token,
    password_needs_rehash,
    validate_password_strength,
    verify_password,
)
from app.services import audit
from app.services.workspaces import create_workspace

router = APIRouter(prefix="/api/auth", tags=["auth"])

REFRESH_COOKIE = "pl_refresh"
CSRF_HEADER = "x-pl-client"
LOCKOUT_THRESHOLD = 10
LOCKOUT_MINUTES = 15


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=200)
    full_name: str = Field(default="", max_length=200)
    workspace_name: str | None = Field(default=None, max_length=120)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=200)


class ProfileIn(BaseModel):
    full_name: str = Field(max_length=200)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=1, max_length=200)


def _require_csrf_header(request: Request) -> None:
    # Custom headers cannot be sent cross-site without a CORS preflight, which is only allowed for the
    # configured frontend origin. Together with SameSite=Strict this blocks CSRF on cookie endpoints.
    if request.headers.get(CSRF_HEADER) != "web":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing client header")


def _set_refresh_cookie(response: Response, token: str) -> None:
    s = get_settings()
    response.set_cookie(
        REFRESH_COOKIE,
        token,
        max_age=s.refresh_token_days * 86400,
        httponly=True,
        secure=s.secure_cookies,
        samesite="strict",
        path="/api/auth",
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        REFRESH_COOKIE,
        path="/api/auth",
        secure=get_settings().secure_cookies,
        httponly=True,
        samesite="strict",
    )


def _issue_session(
    db: Session, user: User, request: Request, response: Response, family_id: uuid.UUID | None = None
) -> TokenOut:
    s = get_settings()
    token = new_opaque_token()
    db.add(
        AuthSession(
            user_id=user.id,
            token_hash=hash_token(token),
            family_id=family_id or uuid.uuid4(),
            expires_at=datetime.now(UTC) + timedelta(days=s.refresh_token_days),
            user_agent=(request.headers.get("user-agent") or "")[:300],
            ip_address=client_ip(request),
        )
    )
    _set_refresh_cookie(response, token)
    return TokenOut(
        access_token=create_access_token(user.id, user.token_version),
        expires_in=s.access_token_minutes * 60,
        user=user_out(user),
    )


@router.get("/config")
def auth_config() -> dict[str, bool]:
    return {"registration_enabled": get_settings().registration_enabled}


@router.post("/register", response_model=TokenOut, status_code=status.HTTP_201_CREATED)
def register(
    body: RegisterIn, request: Request, response: Response, db: Session = Depends(get_db)
) -> TokenOut:
    enforce(request, "register", limit=5, window_seconds=3600)
    if not get_settings().registration_enabled:
        raise HTTPException(status_code=403, detail="Registration is disabled on this server.")
    problem = validate_password_strength(body.password)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    email = body.email.lower()
    if db.scalar(select(User.id).where(func.lower(User.email) == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    user = User(
        email=email, password_hash=hash_password(body.password), full_name=" ".join(body.full_name.split())
    )
    db.add(user)
    db.flush()
    name = (body.workspace_name or "").strip() or (
        f"{user.full_name.split()[0]}'s workspace" if user.full_name else "My workspace"
    )
    workspace = create_workspace(db, user, name[:120])
    audit.record(
        db, "user.registered", workspace_id=workspace.id, user_id=user.id, ip_address=client_ip(request)
    )
    token = _issue_session(db, user, request, response)
    db.commit()
    return token


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)) -> TokenOut:
    email = body.email.lower()
    enforce(request, "login-ip", limit=20, window_seconds=300)
    enforce(request, "login-email", limit=8, window_seconds=300, subject=email)
    user = db.scalar(select(User).where(func.lower(User.email) == email))
    now = datetime.now(UTC)
    if user is not None and user.locked_until and user.locked_until > now:
        verify_password(body.password, None)  # equalise timing
        raise HTTPException(status_code=401, detail="Incorrect email or password.")
    if (
        not verify_password(body.password, user.password_hash if user else None)
        or user is None
        or not user.is_active
    ):
        if user is not None:
            user.failed_logins += 1
            if user.failed_logins >= LOCKOUT_THRESHOLD:
                user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
                user.failed_logins = 0
        audit.record(
            db,
            "auth.login_failed",
            user_id=user.id if user else None,
            ip_address=client_ip(request),
            details={"email_hash": hash_token(email)[:16]},
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Incorrect email or password.")
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now
    audit.record(db, "auth.login", user_id=user.id, ip_address=client_ip(request))
    token = _issue_session(db, user, request, response)
    db.commit()
    return token


@router.post("/refresh", response_model=TokenOut)
def refresh(request: Request, response: Response, db: Session = Depends(get_db)) -> TokenOut:
    _require_csrf_header(request)
    enforce(request, "refresh", limit=60, window_seconds=300)
    raw = request.cookies.get(REFRESH_COOKIE)
    if not raw:
        raise HTTPException(status_code=401, detail="No session")
    session = db.scalar(
        select(AuthSession).where(AuthSession.token_hash == hash_token(raw)).with_for_update()
    )
    now = datetime.now(UTC)
    if session is None:
        _clear_refresh_cookie(response)
        raise HTTPException(status_code=401, detail="Session expired")
    if session.revoked_at is not None:
        # Reuse of a rotated token: assume theft and revoke the whole token family.
        db.execute(
            update(AuthSession)
            .where(AuthSession.family_id == session.family_id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        audit.record(
            db, "auth.refresh_reuse_detected", user_id=session.user_id, ip_address=client_ip(request)
        )
        db.commit()
        _clear_refresh_cookie(response)
        raise HTTPException(status_code=401, detail="Session expired")
    user = db.get(User, session.user_id)
    if session.expires_at < now or user is None or not user.is_active:
        session.revoked_at = now
        db.commit()
        _clear_refresh_cookie(response)
        raise HTTPException(status_code=401, detail="Session expired")
    session.revoked_at = now
    token = _issue_session(db, user, request, response, family_id=session.family_id)
    db.commit()
    return token


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> Response:
    _require_csrf_header(request)
    raw = request.cookies.get(REFRESH_COOKIE)
    if raw:
        session = db.scalar(select(AuthSession).where(AuthSession.token_hash == hash_token(raw)))
        if session and session.revoked_at is None:
            session.revoked_at = datetime.now(UTC)
            audit.record(db, "auth.logout", user_id=session.user_id, ip_address=client_ip(request))
            db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    _clear_refresh_cookie(response)
    return response


@router.get("/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, object]:
    rows = db.execute(
        select(Workspace, Membership.role)
        .join(Membership, Membership.workspace_id == Workspace.id)
        .where(Membership.user_id == user.id)
        .order_by(Workspace.created_at)
    ).all()
    return {"user": UserOut.model_validate(user), "workspaces": [workspace_out(w, role) for w, role in rows]}


@router.patch("/me", response_model=UserOut)
def update_profile(
    body: ProfileIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> UserOut:
    user.full_name = " ".join(body.full_name.split())
    db.commit()
    return user_out(user)


@router.post("/change-password", response_model=TokenOut)
def change_password(
    body: ChangePasswordIn,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TokenOut:
    enforce(request, "change-password", limit=10, window_seconds=900, subject=str(user.id))
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    problem = validate_password_strength(body.new_password)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    now = datetime.now(UTC)
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    db.execute(
        update(AuthSession)
        .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    audit.record(db, "auth.password_changed", user_id=user.id, ip_address=client_ip(request))
    token = _issue_session(db, user, request, response)
    db.commit()
    return token


@router.get("/roles")
def roles() -> list[dict[str, str]]:
    return [
        {
            "role": Role.OWNER.value,
            "description": "Everything, including deleting the workspace and managing owners.",
        },
        {
            "role": Role.ADMIN.value,
            "description": "Manage members, privacy settings (AI, retention, detection), custom recognizers; view the audit log.",
        },
        {
            "role": Role.MEMBER.value,
            "description": "Upload, scan, review findings, create redacted exports, download originals and delete documents.",
        },
        {
            "role": Role.VIEWER.value,
            "description": "Read-only: view documents, findings (masked) and download completed redacted exports.",
        },
    ]


class DeleteAccountIn(BaseModel):
    password: str = Field(min_length=1, max_length=200)


@router.post("/delete-account", status_code=status.HTTP_204_NO_CONTENT)
def delete_account(
    body: DeleteAccountIn,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Delete the account. Workspaces where the user is the only owner are deleted with all their documents."""
    from app.services.retention import delete_workspace_files

    enforce(request, "delete-account", limit=5, window_seconds=900, subject=str(user.id))
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=400, detail="Password is incorrect.")
    owned = db.scalars(
        select(Membership.workspace_id).where(
            Membership.user_id == user.id, Membership.role == Role.OWNER.value
        )
    ).all()
    for workspace_id in owned:
        owners = db.scalar(
            select(func.count()).where(
                Membership.workspace_id == workspace_id, Membership.role == Role.OWNER.value
            )
        )
        if (owners or 0) <= 1:
            delete_workspace_files(db, workspace_id)
            workspace = db.get(Workspace, workspace_id)
            if workspace is not None:
                db.delete(workspace)
    audit.record(
        db,
        "auth.account_deleted",
        user_id=None,
        ip_address=client_ip(request),
        details={"user": hash_token(user.email)[:16]},
    )
    db.delete(user)
    db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    _clear_refresh_cookie(response)
    return response
