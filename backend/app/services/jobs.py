"""Scan and export jobs.

With PROCESSING_MODE=background, jobs run in a small thread pool inside the web process and clients poll their
status (Render's free plan has no separate worker service). Untrusted bytes are parsed in the isolated parser
process either way. Jobs interrupted by a restart are re-queued at startup (up to 3 attempts), then failed.

Nothing in this module logs document content: only ids, counts and exception types.
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from app.config import get_settings
from app.crypto import decrypt_text, encrypt_text
from app.db import session_scope
from app.detection import engine
from app.detection.categories import entity_info, replacement_for
from app.documents import sandbox
from app.documents.segments import RedactionPlan, Span
from app.models import CustomRecognizer, Document, Export, Finding, Scan, Workspace
from app.storage import get_blob, put_blob

log = logging.getLogger("privacylens.jobs")
MAX_ATTEMPTS = 3

_pool: ThreadPoolExecutor | None = None


def limits() -> dict[str, int]:
    s = get_settings()
    return {"max_pdf_pages": s.max_pdf_pages, "max_spreadsheet_cells": s.max_spreadsheet_cells}


def _executor() -> ThreadPoolExecutor:
    global _pool
    if _pool is None:
        _pool = ThreadPoolExecutor(max_workers=get_settings().max_concurrent_jobs, thread_name_prefix="job")
    return _pool


def shutdown_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.shutdown(wait=False, cancel_futures=True)
        _pool = None


def submit(kind: str, job_id: uuid.UUID) -> None:
    runner = run_scan if kind == "scan" else run_export
    if get_settings().processing_mode == "inline":
        runner(job_id)
    else:
        _executor().submit(runner, job_id)


def _safe_error(exc: BaseException) -> str:
    if isinstance(exc, sandbox.ParserError):
        return exc.message
    return "Processing failed unexpectedly. Try again; if it keeps failing the file may be unsupported."


# --------------------------------------------------------------------------- scans


def _set_scan(scan_id: uuid.UUID, **values: Any) -> None:
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is not None:
            for k, v in values.items():
                setattr(scan, k, v)


def run_scan(scan_id: uuid.UUID) -> None:
    started = time.monotonic()
    try:
        with session_scope() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status in ("completed", "failed"):
                return
            doc = db.get(Document, scan.document_id)
            ws = db.get(Workspace, scan.workspace_id)
            if doc is None or ws is None or doc.blob_id is None:
                scan.status, scan.error_message = "failed", "The document no longer exists."
                return
            scan.status, scan.progress, scan.started_at = "extracting", 5, datetime.now(UTC)
            scan.attempts += 1
            doc.status = "scanning"
            fmt, blob_id, workspace_id, document_id = doc.format, doc.blob_id, doc.workspace_id, doc.id
            threshold, disabled = scan.score_threshold, set(ws.disabled_entities or [])
            custom = [
                {"name": c.name, "entity_type": c.entity_type, "pattern": c.pattern, "score": c.score}
                for c in db.scalars(
                    select(CustomRecognizer).where(
                        CustomRecognizer.workspace_id == workspace_id, CustomRecognizer.enabled.is_(True)
                    )
                )
            ]
            content = get_blob(db, blob_id, workspace_id)
            doc_warnings = list(doc.warnings or [])

        extracted = sandbox.run("extract", fmt, content, limits(), custom)
        del content
        _set_scan(scan_id, status="detecting", progress=40)
        last = [40]

        def progress(fraction: float) -> None:
            value = 40 + int(fraction * 55)
            if value - last[0] >= 10:
                last[0] = value
                _set_scan(scan_id, progress=value)

        detected = engine.detect(
            extracted, threshold=threshold, disabled_entities=disabled, progress=progress
        )
        cap = get_settings().max_findings_per_scan
        warnings = list(dict.fromkeys(doc_warnings + extracted.warnings))
        if len(detected) > cap:
            warnings.append(f"Only the first {cap} findings were kept; the document has more.")
            detected = detected[:cap]

        with session_scope() as db:
            scan = db.get(Scan, scan_id)
            doc = db.get(Document, document_id)
            if scan is None or doc is None:
                return
            # Reviewer decisions from the previous scan carry over to identical values of the same type.
            previous: dict[tuple[str, str], tuple[str, str | None]] = {}
            if doc.latest_scan_id and doc.latest_scan_id != scan.id:
                for f in db.scalars(
                    select(Finding).where(Finding.scan_id == doc.latest_scan_id, Finding.status != "pending")
                ):
                    previous[(f.value_hash, f.entity_type)] = (f.status, f.replacement)
            removed = {s.id for s in extracted.segments if s.removed_on_export}
            by_category: Counter[str] = Counter()
            by_entity: Counter[str] = Counter()
            carried = 0
            for d in detected:
                category, _, _ = entity_info(d.entity_type)
                vh = engine.value_hash(d.text)
                status, replacement = previous.get((vh, d.entity_type), ("pending", None))
                carried += status != "pending"
                by_category[category] += 1
                by_entity[d.entity_type] += 1
                loc = dict(d.location)
                if d.segment_id in removed:
                    loc["removed_on_export"] = True
                db.add(
                    Finding(
                        workspace_id=scan.workspace_id,
                        document_id=doc.id,
                        scan_id=scan.id,
                        entity_type=d.entity_type,
                        category=category,
                        text_enc=encrypt_text(d.text),
                        context_enc=encrypt_text(d.context),
                        masked_preview=engine.mask(d.text, d.entity_type),
                        value_hash=vh,
                        confidence=d.score,
                        method=d.method,
                        recognizer=d.recognizer[:80],
                        location=loc,
                        location_label=d.label[:200],
                        recommended_action=engine.recommended_action(d.entity_type, d.score, d.method),
                        explanation=d.explanation,
                        status=status,
                        replacement=replacement,
                    )
                )
            info = engine.engine_info()
            scan.engine = {"mode": info.mode, "ner": info.ner, "model": info.model}
            scan.stats = {
                "findings": len(detected),
                "by_category": dict(by_category),
                "by_entity": dict(by_entity),
                "segments": len(extracted.segments),
                "carried_over_decisions": carried,
                "seconds": round(time.monotonic() - started, 2),
            }
            scan.warnings = warnings
            scan.status, scan.progress, scan.completed_at = "completed", 100, datetime.now(UTC)
            doc.properties = {**(doc.properties or {}), **extracted.properties}
            doc.status, doc.latest_scan_id = "scanned", scan.id
        log.info(
            "scan %s completed: %d findings in %.1fs", scan_id, len(detected), time.monotonic() - started
        )
    except Exception as exc:
        log.warning("scan %s failed (%s)", scan_id, type(exc).__name__)
        with session_scope() as db:
            scan = db.get(Scan, scan_id)
            if scan is not None:
                scan.status, scan.error_message = "failed", _safe_error(exc)
                scan.completed_at = datetime.now(UTC)
                doc = db.get(Document, scan.document_id)
                if doc is not None:
                    doc.status = "scanned" if doc.latest_scan_id else "failed"


# --------------------------------------------------------------------------- exports


def export_filename(original: str, fmt: str) -> str:
    stem = original.rsplit(".", 1)[0] if "." in original else original
    return f"{stem[:180]}-redacted.{fmt}"


def build_plan(
    findings: list[Finding], style: str, options: dict[str, Any]
) -> tuple[RedactionPlan, list[str]]:
    spans: list[Span] = []
    values: list[tuple[str, str]] = []
    for f in findings:
        value = decrypt_text(f.text_enc)
        replacement = f.replacement or replacement_for(f.entity_type, style)
        loc = f.location or {}
        if (
            not f.edited
            and loc.get("segment")
            and loc.get("start") is not None
            and not loc.get("removed_on_export")
        ):
            spans.append(Span(str(loc["segment"]), int(loc["start"]), int(loc["end"]), replacement))
        values.append((value, replacement))
    return RedactionPlan(spans=spans, values=values, options=options), [v for v, _ in values]


def run_export(export_id: uuid.UUID) -> None:
    started = time.monotonic()
    try:
        with session_scope() as db:
            export = db.get(Export, export_id)
            if export is None or export.status in ("completed", "failed", "expired"):
                return
            doc = db.get(Document, export.document_id)
            ws = db.get(Workspace, export.workspace_id)
            if doc is None or ws is None or doc.blob_id is None:
                export.status, export.error_message = "failed", "The document no longer exists."
                return
            export.status = "redacting"
            findings = db.scalars(
                select(Finding).where(Finding.scan_id == export.scan_id, Finding.status == "confirmed")
            ).all()
            options = dict(export.options or {})
            plan, values = build_plan(list(findings), options.get("style", ws.replacement_style), options)
            fmt, blob_id, workspace_id, expected_sha = doc.format, doc.blob_id, doc.workspace_id, doc.sha256
            content = get_blob(db, blob_id, workspace_id)
            findings_count = len(findings)
            retention_days = ws.export_retention_days

        if hashlib.sha256(content).hexdigest() != expected_sha:
            raise sandbox.ParserError(
                "The stored original failed its integrity check; the export was not created."
            )
        output = sandbox.run("redact", fmt, content, plan, limits())
        _set_export_status(export_id, "verifying")
        report = sandbox.run("verify", fmt, output.content, values, limits())

        with session_scope() as db:
            export = db.get(Export, export_id)
            if export is None:
                return
            # The original must be byte-for-byte unchanged after redaction.
            original_now = get_blob(db, blob_id, workspace_id)
            unchanged = hashlib.sha256(original_now).hexdigest() == expected_sha
            checks = [
                *report.checks,
                {
                    "name": "Original document unchanged",
                    "passed": unchanged,
                    "detail": "SHA-256 of the stored original re-checked after redaction",
                },
            ]
            passed = report.passed and unchanged
            export.verification = {
                "passed": passed,
                "checks": checks,
                "leaks": report.leaks,
                "leak_locations": report.leak_locations,
                "values_checked": len({v.strip().lower() for v in values if v.strip()}),
                "verified_at": datetime.now(UTC).isoformat(),
            }
            export.findings_redacted = findings_count
            export.occurrences_redacted = output.occurrences
            details = output.details or {}
            export.options = {**(export.options or {}), "result": details}
            if not passed:
                export.status = "failed"
                export.error_message = (
                    f"Verification found {report.leaks} place(s) where redacted information could still be "
                    "recovered, so the file was discarded. See the verification report."
                )
                export.completed_at = datetime.now(UTC)
                log.warning("export %s discarded: verification failed", export_id)
                return
            blob = put_blob(db, workspace_id, output.content)
            export.blob_id, export.size_bytes, export.sha256 = blob.id, blob.size_bytes, blob.sha256
            export.status, export.completed_at = "completed", datetime.now(UTC)
            expires = datetime.now(UTC) + timedelta(days=retention_days)
            document = db.get(Document, export.document_id)
            if document is not None and document.expires_at is not None:
                expires = min(expires, document.expires_at)  # an export never outlives its original
            export.expires_at = expires
        log.info("export %s completed in %.1fs", export_id, time.monotonic() - started)
    except Exception as exc:
        log.warning("export %s failed (%s)", export_id, type(exc).__name__)
        with session_scope() as db:
            export = db.get(Export, export_id)
            if export is not None:
                export.status, export.error_message = "failed", _safe_error(exc)
                export.completed_at = datetime.now(UTC)


def _set_export_status(export_id: uuid.UUID, status: str) -> None:
    with session_scope() as db:
        export = db.get(Export, export_id)
        if export is not None:
            export.status = status


# --------------------------------------------------------------------------- recovery


def resume_interrupted() -> int:
    """Re-queue jobs that were running when the process stopped (worker failure / restart)."""
    resumed = 0
    with session_scope() as db:
        scans = db.scalars(select(Scan).where(Scan.status.in_(("queued", "extracting", "detecting")))).all()
        exports = db.scalars(
            select(Export).where(Export.status.in_(("queued", "redacting", "verifying")))
        ).all()
        to_run: list[tuple[str, uuid.UUID]] = []
        for scan in scans:
            if scan.attempts >= MAX_ATTEMPTS:
                scan.status, scan.error_message = (
                    "failed",
                    "Processing was interrupted repeatedly and was stopped.",
                )
            else:
                scan.status = "queued"
                to_run.append(("scan", scan.id))
        for export in exports:
            export.status = "queued"
            to_run.append(("export", export.id))
        # Partial findings of an interrupted scan are discarded before it runs again.
        for kind, job_id in to_run:
            if kind == "scan":
                for f in db.scalars(select(Finding).where(Finding.scan_id == job_id)):
                    db.delete(f)
    for kind, job_id in to_run:
        submit(kind, job_id)
        resumed += 1
    return resumed


def worker_info() -> dict[str, Any]:
    s = get_settings()
    return {
        "mode": s.processing_mode,
        "workers": s.max_concurrent_jobs,
        "isolation": s.parser_isolation,
        "pid": os.getpid(),
    }
