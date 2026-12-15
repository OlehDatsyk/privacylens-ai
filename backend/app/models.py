"""SQLAlchemy ORM models.

Every tenant-owned row carries ``workspace_id`` (ON DELETE CASCADE). Isolation is enforced by filtering on it in
every query; deleting a workspace removes all its data.

Document content never sits in a plain column: original files and exports are encrypted blobs (see
``app.storage``), and the text of each finding (``text_enc``, ``context_enc``) is encrypted with the data key.
Only a masked preview (``j***@e******.com``) is stored in the clear so that lists can be rendered without decrypting.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


def _updated() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


def _ws_fk() -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )


def _user_fk() -> Any:
    return mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )


class Role(enum.StrEnum):
    VIEWER = "viewer"
    MEMBER = "member"
    ADMIN = "admin"
    OWNER = "owner"


ROLE_RANK: dict[Role, int] = {Role.VIEWER: 0, Role.MEMBER: 1, Role.ADMIN: 2, Role.OWNER: 3}


# --------------------------------------------------------------------------- accounts


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(200), nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    token_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_workspace_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()

    __table_args__ = (Index("uq_users_email_lower", text("lower(email)"), unique=True),)


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    family_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    user_agent: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    created_at: Mapped[datetime] = _created()


class Workspace(Base):
    """A tenant. Privacy settings live here and are managed by admins on the Privacy settings page."""

    __tablename__ = "workspaces"
    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    # AI: off (default) | metadata (categories, counts and masked previews only) | content (document snippets
    # may be sent to the external provider; needs AI_ALLOW_DOCUMENT_CONTENT on the server and recorded consent).
    ai_mode: Mapped[str] = mapped_column(String(10), default="off", nullable=False)
    ai_consent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ai_consent_by: Mapped[uuid.UUID | None] = _user_fk()
    retention_days: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    export_retention_days: Mapped[int] = mapped_column(Integer, default=7, nullable=False)
    score_threshold: Mapped[float] = mapped_column(Float, default=0.4, nullable=False)
    # Entity types switched off for this workspace (detected entities of these types are dropped).
    disabled_entities: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    # label ("[EMAIL_ADDRESS]") | redacted ("[REDACTED]") | mask ("█████")
    replacement_style: Mapped[str] = mapped_column(String(10), default="label", nullable=False)
    created_by: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class Membership(Base):
    __tablename__ = "memberships"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    created_at: Mapped[datetime] = _created()

    __table_args__ = (UniqueConstraint("workspace_id", "user_id", name="uq_membership"),)


class AuditEvent(Base):
    """Who did what, never document content (no filenames, values or text in ``details``)."""

    __tablename__ = "audit_events"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=True, index=True
    )
    user_id: Mapped[uuid.UUID | None] = _user_fk()
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target_type: Mapped[str] = mapped_column(String(40), default="", nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class UsageCounter(Base):
    """Per-workspace daily counters (scans, exports, AI requests) for quotas."""

    __tablename__ = "usage_counters"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    day: Mapped[str] = mapped_column(String(10), nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    __table_args__ = (UniqueConstraint("workspace_id", "day", "kind", name="uq_usage_counter"),)


# --------------------------------------------------------------------------- storage


class StoredBlob(Base):
    """Encrypted file content (AES-256-GCM with a per-blob data key).

    With the database backend ``ciphertext`` holds the bytes; with the filesystem backend it is empty and the
    ciphertext lives in a file named after ``id``. ``wrapped_key`` is the per-blob key encrypted with the master
    key: deleting the row (and overwriting the file) destroys the only copy of that key ("crypto-shredding").
    """

    __tablename__ = "stored_blobs"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    backend: Mapped[str] = mapped_column(String(12), nullable=False)
    wrapped_key: Mapped[str] = mapped_column(Text, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    created_at: Mapped[datetime] = _created()


# --------------------------------------------------------------------------- documents


class Document(Base):
    """An uploaded document. The original bytes are stored once, encrypted, and are never modified."""

    __tablename__ = "documents"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    filename: Mapped[str] = mapped_column(String(255), nullable=False)  # sanitised display name only
    format: Mapped[str] = mapped_column(String(10), nullable=False)  # pdf | docx | xlsx | csv | txt
    content_type: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    blob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("stored_blobs.id", ondelete="SET NULL"), nullable=True
    )
    # uploaded | scanning | scanned | failed
    status: Mapped[str] = mapped_column(String(20), default="uploaded", nullable=False)
    # Facts found during validation: pages, sheets, hidden sheets, images, macros, active content...
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    malware_scan: Mapped[str] = mapped_column(String(20), default="not_scanned", nullable=False)
    latest_scan_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_by: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)

    __table_args__ = (Index("ix_documents_ws_created", "workspace_id", "created_at"),)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    document_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # queued | extracting | detecting | completed | failed
    status: Mapped[str] = mapped_column(String(20), default="queued", nullable=False)
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    score_threshold: Mapped[float] = mapped_column(Float, default=0.4, nullable=False)
    engine: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    stats: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Finding(Base):
    """One detected (or manually added) piece of sensitive information.

    ``status``: pending (needs review) | confirmed (will be redacted) | rejected (false positive) |
    ignored (real but intentionally kept). Nothing is redacted until a reviewer confirms it.
    """

    __tablename__ = "findings"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    document_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    category: Mapped[str] = mapped_column(
        String(20), nullable=False
    )  # contact | identity | financial | secret ...
    text_enc: Mapped[str] = mapped_column(Text, nullable=False)
    context_enc: Mapped[str] = mapped_column(Text, default="", nullable=False)
    masked_preview: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    value_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    method: Mapped[str] = mapped_column(
        String(12), nullable=False
    )  # regex | ner | checksum | custom | ai | manual
    recognizer: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    # {"segment": "p3:b2:l4", "page": 3, "start": 10, "end": 25, "rects": [[x0,y0,x1,y1]], "sheet": ..., "cell": ...}
    location: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    location_label: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(10), default="review", nullable=False)
    explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(10), default="pending", nullable=False)
    replacement: Mapped[str | None] = mapped_column(String(80), nullable=True)
    edited: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ai_assessment: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    reviewed_by: Mapped[uuid.UUID | None] = _user_fk()
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()

    __table_args__ = (Index("ix_findings_doc_status", "document_id", "status"),)


class Export(Base):
    """A redacted copy of a document, its verification report and its own encrypted blob."""

    __tablename__ = "exports"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    document_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    # queued | redacting | verifying | completed | failed
    status: Mapped[str] = mapped_column(String(20), default="queued", nullable=False)
    format: Mapped[str] = mapped_column(String(10), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    options: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    blob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("stored_blobs.id", ondelete="SET NULL"), nullable=True
    )
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    findings_redacted: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    occurrences_redacted: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # {"passed": bool, "checks": [...], "leaks": n} - never contains the redacted values themselves
    verification: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    download_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created()
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


class CustomRecognizer(Base):
    """A workspace-defined regex (with optional context words) that produces findings of its own type."""

    __tablename__ = "custom_recognizers"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    pattern: Mapped[str] = mapped_column(String(500), nullable=False)
    score: Mapped[float] = mapped_column(Float, default=0.6, nullable=False)
    context_words: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    category: Mapped[str] = mapped_column(String(20), default="custom", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created()

    __table_args__ = (UniqueConstraint("workspace_id", "entity_type", name="uq_custom_recognizer_entity"),)


class AIResult(Base):
    """A stored AI (or rule-based) privacy summary / classification / suggestion run, with what was sent."""

    __tablename__ = "ai_results"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = _ws_fk()
    document_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task: Mapped[str] = mapped_column(String(20), nullable=False)  # summary | classify | suggest
    source: Mapped[str] = mapped_column(String(10), default="rules", nullable=False)  # ai | rules
    provider: Mapped[str] = mapped_column(String(20), default="", nullable=False)
    model: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    # What left the server: "none", "metadata" or "content", and how many characters.
    data_shared: Mapped[str] = mapped_column(String(10), default="none", nullable=False)
    input_chars: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    output: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    validation: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    created_by: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created()
