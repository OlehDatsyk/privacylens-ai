"""AI-assisted review (optional). See ``app.ai.tasks`` for exactly what may be sent in each mode.

* Everything is off by default. ``summary`` falls back to a rule-based summary that sends nothing anywhere.
* ``GET .../ai/preview`` shows the exact text a task would send before anything is sent.
* AI output is advisory: classifications are notes on findings and suggestions become *pending* findings.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai import tasks
from app.ai.providers import AIError, provider_status
from app.config import get_settings
from app.crypto import decrypt_text, encrypt_text
from app.db import get_db
from app.deps import WorkspaceContext, get_in_workspace, require_role, workspace_context
from app.detection import engine
from app.detection.categories import entity_info
from app.documents import sandbox
from app.documents.redact import value_pattern
from app.documents.segments import Extracted
from app.models import AIResult, Document, Finding, Role
from app.ratelimit import enforce
from app.schemas import ai_result_out, finding_out
from app.services import audit, jobs, usage
from app.storage import get_blob

router = APIRouter(prefix="/api/workspaces/{workspace_id}/documents/{document_id}/ai", tags=["ai"])

Task = Literal["summary", "classify", "suggest"]
MAX_CLASSIFY = 25
_MARKERS = re.compile(r"[⟦⟧]")


def _doc(db: Session, ctx: WorkspaceContext, document_id: uuid.UUID) -> Document:
    doc = get_in_workspace(db, Document, document_id, ctx, "Document")
    if doc.latest_scan_id is None:
        raise HTTPException(status_code=409, detail="Scan the document first.")
    return doc


def _findings(db: Session, doc: Document) -> list[Finding]:
    return list(db.scalars(select(Finding).where(Finding.scan_id == doc.latest_scan_id)).all())


def _placeholder(text: str, values: list[tuple[str, str]]) -> str:
    """Replace every detected value with a [TYPE] placeholder (longest first)."""
    for value, entity in sorted(values, key=lambda v: -len(v[0])):
        pattern = value_pattern(value)
        if pattern is not None:
            text = pattern.sub(f"[{entity}]", text)
    return text


def _known_values(findings: list[Finding]) -> list[tuple[str, str]]:
    return [(decrypt_text(f.text_enc), f.entity_type) for f in findings if f.status != "rejected"]


# --------------------------------------------------------------------------- payload builders


def _summary_payload(doc: Document, findings: list[Finding]) -> dict[str, Any]:
    return tasks.summary_payload(
        doc.format,
        doc.properties or {},
        [
            {
                "entity_type": f.entity_type,
                "category": f.category,
                "confidence": f.confidence,
                "method": f.method,
                "status": f.status,
                "location": f.location,
            }
            for f in findings
        ],
    )


def _classify_items(findings: list[Finding]) -> tuple[list[dict[str, Any]], dict[str, Finding]]:
    ambiguous = [
        f
        for f in findings
        if f.status == "pending" and (f.recommended_action == "review" or f.confidence < 0.8)
    ]
    ambiguous.sort(key=lambda f: f.confidence)
    ambiguous = ambiguous[:MAX_CLASSIFY]
    others = _known_values(findings)
    items: list[dict[str, Any]] = []
    refs: dict[str, Finding] = {}
    for i, f in enumerate(ambiguous, 1):
        value = decrypt_text(f.text_enc)
        context = _MARKERS.sub("", decrypt_text(f.context_enc))
        # Other detected values in the window are hidden; the value being classified stays.
        context = _placeholder(
            context, [(v, e) for v, e in others if v.strip().lower() != value.strip().lower()]
        )
        ref = f"f{i}"
        refs[ref] = f
        items.append(
            {"ref": ref, "entity_type": f.entity_type, "value": value[:200], "context": context[:300]}
        )
    return items, refs


def _extract(db: Session, ctx: WorkspaceContext, doc: Document) -> Extracted:
    if doc.blob_id is None:
        raise HTTPException(status_code=410, detail="The original file has been deleted.")
    try:
        result: Extracted = sandbox.run(
            "extract", doc.format, get_blob(db, doc.blob_id, ctx.workspace_id), jobs.limits(), []
        )
    except sandbox.ParserError as exc:
        raise HTTPException(status_code=422, detail=exc.message) from exc
    return result


def _suggest_text(extracted: Extracted, findings: list[Finding]) -> tuple[str, str, bool]:
    """(placeholder text sent to the AI, original text used for validation, truncated?)"""
    limit = get_settings().ai_max_input_chars
    original = "\n".join(s.text for s in extracted.segments if s.text.strip())
    masked = _placeholder(original, _known_values(findings))
    return masked[:limit], original, len(masked) > limit


def _prompt_for(task: str, db: Session, ctx: WorkspaceContext, doc: Document) -> dict[str, Any]:
    findings = _findings(db, doc)
    if task == "summary":
        payload = _summary_payload(doc, findings)
        import json

        return {
            "data_shared": "metadata",
            "text": json.dumps(payload, indent=1),
            "payload": payload,
            "findings": findings,
        }
    if task == "classify":
        items, refs = _classify_items(findings)
        return {
            "data_shared": "content",
            "text": tasks.classify_prompt(items) if items else "",
            "items": items,
            "refs": refs,
            "findings": findings,
        }
    extracted = _extract(db, ctx, doc)
    masked, original, truncated = _suggest_text(extracted, findings)
    return {
        "data_shared": "content",
        "text": tasks.suggest_prompt(masked),
        "original": original,
        "truncated": truncated,
        "extracted": extracted,
        "findings": findings,
    }


# --------------------------------------------------------------------------- routes


@router.get("")
def ai_overview(
    document_id: uuid.UUID, ctx: WorkspaceContext = Depends(workspace_context), db: Session = Depends(get_db)
) -> dict[str, Any]:
    doc = get_in_workspace(db, Document, document_id, ctx, "Document")
    results = db.scalars(
        select(AIResult)
        .where(AIResult.document_id == doc.id, AIResult.workspace_id == ctx.workspace_id)
        .order_by(AIResult.created_at.desc())
        .limit(30)
    ).all()
    availability = {}
    for task in tasks.TASKS:
        allowed, reason = tasks.ai_allowed(task, ctx.workspace.ai_mode)
        availability[task] = {
            "ai": allowed,
            "reason": reason,
            "rule_based_fallback": task == "summary",
            "sends": "nothing"
            if not allowed
            else ("finding metadata only" if task == "summary" else "document text"),
        }
    status = provider_status()
    return {
        "ai_mode": ctx.workspace.ai_mode,
        "provider": {
            "configured": status["configured"],
            "provider": status["provider"],
            "model": status["model"],
            "message": status["message"],
        },
        "server_allows_content": get_settings().ai_allow_document_content,
        "tasks": availability,
        "results": [ai_result_out(r) for r in results],
    }


@router.get("/preview")
def preview(
    document_id: uuid.UUID,
    request: Request,
    task: Task = Query(...),
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Exactly what the task would send to the AI provider. Nothing is sent."""
    enforce(request, "ai-preview", limit=30, window_seconds=60, subject=str(ctx.user.id))
    doc = _doc(db, ctx, document_id)
    built = _prompt_for(task, db, ctx, doc)
    allowed, reason = tasks.ai_allowed(task, ctx.workspace.ai_mode)
    audit.record(
        db,
        "ai.preview_viewed",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        details={"task": task},
        ip_address=ctx.ip,
    )
    db.commit()
    return {
        "task": task,
        "allowed": allowed,
        "reason": reason,
        "data_shared": built["data_shared"] if allowed else "none",
        "system_prompt": tasks.SYSTEM_BASE,
        "user_prompt": built["text"],
        "characters": len(built["text"]),
        "truncated": bool(built.get("truncated")),
    }


def _store(db: Session, ctx: WorkspaceContext, doc: Document, task: str, **values: Any) -> AIResult:
    result = AIResult(
        workspace_id=ctx.workspace_id, document_id=doc.id, task=task, created_by=ctx.user.id, **values
    )
    db.add(result)
    db.flush()
    return result


@router.post("/{task}")
def run_task(
    document_id: uuid.UUID,
    task: Task,
    request: Request,
    ctx: WorkspaceContext = Depends(require_role(Role.MEMBER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = get_settings()
    enforce(request, "ai", limit=10, window_seconds=60, subject=str(ctx.user.id))
    doc = _doc(db, ctx, document_id)
    allowed, reason = tasks.ai_allowed(task, ctx.workspace.ai_mode)

    if not allowed:
        if task != "summary":
            raise HTTPException(status_code=403, detail=reason)
        payload = _summary_payload(doc, _findings(db, doc))
        result = _store(
            db,
            ctx,
            doc,
            task,
            source="rules",
            data_shared="none",
            output=tasks.rule_summary(payload),
            validation={"valid": True, "note": reason},
        )
        audit.record(
            db,
            "ai.summary_rules",
            workspace_id=ctx.workspace_id,
            user_id=ctx.user.id,
            target_type="document",
            target_id=doc.id,
            ip_address=ctx.ip,
        )
        db.commit()
        return {"result": ai_result_out(result), "created_findings": [], "classified": 0}

    built = _prompt_for(task, db, ctx, doc)
    if task == "classify" and not built["items"]:
        raise HTTPException(status_code=409, detail="There are no pending, uncertain findings to classify.")
    usage.consume(db, ctx.workspace_id, "ai", s.ai_requests_per_day_per_workspace, "AI requests")
    db.commit()  # the request counts even if the provider fails
    schema = {
        "summary": tasks.SUMMARY_SCHEMA,
        "classify": tasks.CLASSIFY_SCHEMA,
        "suggest": tasks.SUGGEST_SCHEMA,
    }[task]
    try:
        output, provider_name, model = tasks.run(task, built["text"], schema)
    except AIError as exc:
        audit.record(
            db,
            "ai.failed",
            workspace_id=ctx.workspace_id,
            user_id=ctx.user.id,
            target_type="document",
            target_id=doc.id,
            details={"task": task, "retryable": exc.retryable},
            ip_address=ctx.ip,
        )
        db.commit()
        raise HTTPException(status_code=502, detail=f"The AI provider request failed: {exc.message}") from exc

    created: list[Finding] = []
    classified = 0
    common = {
        "source": "ai",
        "provider": provider_name,
        "model": model[:80],
        "data_shared": built["data_shared"],
        "input_chars": len(built["text"]),
    }
    if task == "summary":
        clean, validation = tasks.validate_summary(output, built["payload"])
        result = _store(db, ctx, doc, task, output=clean, validation=validation, **common)
    elif task == "classify":
        items, validation = tasks.validate_classify(output, set(built["refs"]))
        now = datetime.now(UTC).isoformat()
        stored = []
        for item in items:
            f: Finding = built["refs"][item["ref"]]
            f.ai_assessment = {
                "verdict": item["verdict"],
                "reason": item["reason"],
                "provider": provider_name,
                "at": now,
            }
            stored.append({"finding_id": str(f.id), "verdict": item["verdict"]})
            classified += 1
        result = _store(db, ctx, doc, task, output={"items": stored}, validation=validation, **common)
    else:
        known = {v.strip().lower() for v, _ in _known_values(built["findings"])}
        suggestions, validation = tasks.validate_suggestions(output, built["original"], known)
        extracted: Extracted = built["extracted"]
        for sug in suggestions:
            pattern = value_pattern(sug["text"])
            if pattern is None:
                continue
            hit = next(
                ((seg, m) for seg in extracted.segments for m in [pattern.search(seg.text)] if m), None
            )
            if hit is None:
                continue
            seg, m = hit
            loc, label = engine.location_for(seg, m.start(), m.end())
            category = entity_info(sug["entity_type"])[0]
            f = Finding(
                workspace_id=ctx.workspace_id,
                document_id=doc.id,
                scan_id=doc.latest_scan_id,
                entity_type=sug["entity_type"],
                category=category,
                text_enc=encrypt_text(sug["text"]),
                context_enc=encrypt_text(engine.context_window(seg.text, m.start(), m.end())),
                masked_preview=engine.mask(sug["text"], sug["entity_type"]),
                value_hash=engine.value_hash(sug["text"]),
                confidence=0.5,
                method="ai",
                recognizer=f"AI ({provider_name})"[:80],
                location=loc,
                location_label=label[:200],
                recommended_action="review",
                explanation=f"Suggested by AI: {sug['reason']}"[:1000]
                if sug["reason"]
                else "Suggested by AI.",
                status="pending",
            )
            db.add(f)
            created.append(f)
        db.flush()
        result = _store(
            db,
            ctx,
            doc,
            task,
            output={
                "created_finding_ids": [str(f.id) for f in created],
                "suggested": len(suggestions),
                "truncated_input": built["truncated"],
            },
            validation=validation,
            **common,
        )
    audit.record(
        db,
        f"ai.{task}",
        workspace_id=ctx.workspace_id,
        user_id=ctx.user.id,
        target_type="document",
        target_id=doc.id,
        details={
            "provider": provider_name,
            "data_shared": built["data_shared"],
            "input_chars": len(built["text"]),
        },
        ip_address=ctx.ip,
    )
    db.commit()
    return {
        "result": ai_result_out(result),
        "created_findings": [finding_out(f) for f in created],
        "classified": classified,
    }
