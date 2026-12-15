"""Jobs that touch untrusted document bytes. They run in the isolated parser process (see sandbox.py).

This module must stay light: it is imported by a freshly spawned process and must not import the web app,
the database layer or the NLP model.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from typing import Any

from app.documents import extract as ex
from app.documents import redact as rd
from app.documents import verify as vf
from app.documents.segments import Extracted, RedactionOutput, RedactionPlan, VerificationReport

CUSTOM_PATTERN_BUDGET_SECONDS = 20.0


def job_extract(fmt: str, content: bytes, limits: dict[str, int], custom: list[dict[str, Any]]) -> Extracted:
    extracted = ex.extract(fmt, content, limits)
    if custom:
        started = time.monotonic()
        compiled = [(re.compile(c["pattern"]), c) for c in custom]
        for segment in extracted.segments:
            for pattern, spec in compiled:
                for match in pattern.finditer(segment.text):
                    if match.end() <= match.start():
                        continue
                    extracted.custom_matches.append(
                        (
                            segment.id,
                            match.start(),
                            match.end(),
                            spec["entity_type"],
                            float(spec["score"]),
                            spec["name"],
                        )
                    )
                    if len(extracted.custom_matches) > 50_000:
                        break
            if time.monotonic() - started > CUSTOM_PATTERN_BUDGET_SECONDS:
                extracted.warnings.append("Custom patterns took too long and were stopped early.")
                break
    return extracted


def job_redact(fmt: str, content: bytes, plan: RedactionPlan, limits: dict[str, int]) -> RedactionOutput:
    return rd.redact(fmt, content, plan, limits)


def job_verify(fmt: str, content: bytes, values: list[str], limits: dict[str, int]) -> VerificationReport:
    return vf.verify(fmt, content, values, limits)


def job_render_page(content: bytes, page_number: int, zoom: float) -> tuple[bytes, float, float]:
    """Render one PDF page to PNG. Returns (png, page width, page height) in PDF points."""
    import pymupdf

    with pymupdf.open(stream=content, filetype="pdf") as doc:
        if doc.needs_pass:
            raise ValueError("encrypted")
        if not 0 <= page_number < doc.page_count:
            raise IndexError("page out of range")
        page = doc.load_page(page_number)
        pix = page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom), alpha=False, annots=False)
        return pix.tobytes("png"), float(page.rect.width), float(page.rect.height)


def job_match(pattern: str, sample: str) -> list[tuple[int, int]]:
    """Run a custom pattern against sample text (pattern tester)."""
    out: list[tuple[int, int]] = []
    for m in re.compile(pattern).finditer(sample):
        if m.end() > m.start():
            out.append((m.start(), m.end()))
        if len(out) >= 200:
            break
    return out


def job_ping() -> str:
    return "pong"


def job_sleep(seconds: float) -> str:  # used by tests to prove the timeout works
    time.sleep(seconds)
    return "done"


def job_allocate(megabytes: int) -> int:  # used by tests to prove the memory limit works
    block = bytearray(megabytes * 1024 * 1024)
    return len(block)


JOBS: dict[str, Callable[..., Any]] = {
    "extract": job_extract,
    "redact": job_redact,
    "verify": job_verify,
    "render_page": job_render_page,
    "match": job_match,
    "ping": job_ping,
    "sleep": job_sleep,
    "allocate": job_allocate,
}
