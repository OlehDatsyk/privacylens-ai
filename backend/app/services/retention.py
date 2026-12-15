"""Secure deletion and retention.

* ``delete_document`` securely deletes the original and every export (see ``app.storage.delete_blob``), then the
  document row, whose scans, findings (encrypted text) and AI results are removed by ON DELETE CASCADE.
* ``sweep`` deletes documents past their retention date and expires exports past theirs (the export row stays in
  the history without its file). It runs periodically in the web process while it is awake.
"""

from __future__ import annotations

import logging
import threading
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import session_scope
from app.models import Document, Export, StoredBlob
from app.services import audit
from app.storage import delete_blob

log = logging.getLogger("privacylens.retention")


def delete_export_file(db: Session, export: Export) -> None:
    delete_blob(db, export.blob_id)
    export.blob_id = None


def delete_document(db: Session, doc: Document) -> None:
    exports = db.scalars(select(Export).where(Export.document_id == doc.id)).all()
    for export in exports:
        delete_blob(db, export.blob_id)
    blob_id = doc.blob_id
    doc.blob_id = None
    db.flush()
    delete_blob(db, blob_id)
    db.delete(doc)
    db.flush()


def delete_workspace_files(db: Session, workspace_id: uuid.UUID) -> int:
    """Securely delete every stored file of a workspace (before the workspace row is deleted)."""
    blobs = db.scalars(select(StoredBlob.id).where(StoredBlob.workspace_id == workspace_id)).all()
    for doc in db.scalars(select(Document).where(Document.workspace_id == workspace_id)).all():
        doc.blob_id = None
    for export in db.scalars(select(Export).where(Export.workspace_id == workspace_id)).all():
        export.blob_id = None
    db.flush()
    for blob_id in blobs:
        delete_blob(db, blob_id)
    return len(blobs)


def sweep(now: datetime | None = None) -> dict[str, int]:
    now = now or datetime.now(UTC)
    deleted_docs = expired_exports = 0
    with session_scope() as db:
        docs = db.scalars(
            select(Document).where(Document.expires_at.is_not(None), Document.expires_at <= now).limit(200)
        ).all()
        for doc in docs:
            workspace_id, doc_id = doc.workspace_id, doc.id
            delete_document(db, doc)
            audit.record(
                db,
                "document.deleted_by_retention",
                workspace_id=workspace_id,
                target_type="document",
                target_id=doc_id,
            )
            deleted_docs += 1
        exports = db.scalars(
            select(Export)
            .where(Export.expires_at.is_not(None), Export.expires_at <= now, Export.blob_id.is_not(None))
            .limit(500)
        ).all()
        for export in exports:
            delete_export_file(db, export)
            export.status = "expired"
            audit.record(
                db,
                "export.expired",
                workspace_id=export.workspace_id,
                target_type="export",
                target_id=export.id,
            )
            expired_exports += 1
    if deleted_docs or expired_exports:
        log.info("retention: %d document(s) deleted, %d export(s) expired", deleted_docs, expired_exports)
    return {"documents_deleted": deleted_docs, "exports_expired": expired_exports}


class Sweeper:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="retention-sweeper", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        interval = get_settings().retention_sweep_minutes * 60
        while not self._stop.is_set():
            try:
                sweep()
            except Exception as exc:
                log.warning("retention sweep failed (%s)", type(exc).__name__)
            self._stop.wait(interval)

    def stop(self) -> None:
        self._stop.set()


sweeper = Sweeper()
