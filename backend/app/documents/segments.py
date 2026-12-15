"""Plain data passed between the isolated parser process and the web process (must stay picklable)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Segment:
    """A piece of document text with its location.

    ``id`` is deterministic for the same input bytes, so redaction can find the segment again.
    ``prefix`` is context that is analysed with the text but is not part of it (a CSV/XLSX column header).
    ``boxes`` (PDF only): one (x0, y0, x1, y1) box per character of ``text``, or None for synthetic characters.
    """

    id: str
    text: str
    label: str
    location: dict[str, Any] = field(default_factory=dict)
    prefix: str = ""
    boxes: list[tuple[float, float, float, float] | None] | None = None
    # Text that is removed wholesale on export (metadata, annotations): findings are informative only.
    removed_on_export: bool = False


@dataclass
class Extracted:
    segments: list[Segment]
    properties: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    # Matches of workspace-defined patterns, computed inside the time-limited parser process:
    # (segment id, start, end, entity_type, score, recognizer name)
    custom_matches: list[tuple[str, int, int, str, float, str]] = field(default_factory=list)


@dataclass
class Span:
    """One region to redact inside a segment."""

    segment_id: str
    start: int
    end: int
    replacement: str


@dataclass
class RedactionPlan:
    spans: list[Span]
    # Exact values to remove wherever they occur (all occurrences + XML sweep + verification).
    values: list[tuple[str, str]]  # (value, replacement)
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class RedactionOutput:
    content: bytes
    occurrences: int
    warnings: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class VerificationReport:
    passed: bool
    checks: list[dict[str, Any]]
    leaks: int
    leak_locations: list[str] = field(default_factory=list)
