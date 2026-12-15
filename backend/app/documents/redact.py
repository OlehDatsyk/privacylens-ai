"""Redaction: produce a cleaned copy of a document. Runs inside the isolated parser process.

Principles
* Content is removed or replaced in the file itself - never covered by an overlay.
* Every confirmed value is removed wherever it occurs in the document (all occurrences, including hidden sheets,
  headers, comments, tracked changes, hyperlinks and metadata), not only at the position where it was found.
* Metadata that commonly identifies people (author, last modified by, company, comments' authors) is cleared.
* The original bytes are never modified: the caller passes a copy and stores the result as a new file.
"""

from __future__ import annotations

import contextlib
import csv
import io
import re
from collections.abc import Iterable
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from app.documents import extract as ex
from app.documents.ooxml import (
    NON_CONTENT_PARTS,
    paragraphs,
    parse_xml,
    read_package,
    replace_in_paragraph,
    write_package,
)
from app.documents.segments import RedactionOutput, RedactionPlan, Segment, Span

MIN_VALUE_LEN = 3
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
_NUMBER = re.compile(r"^[+-]?(\d+([.,]\d+)*|\.\d+)([eE][+-]?\d+)?$")


# --------------------------------------------------------------------------- planning


def value_pattern(value: str) -> re.Pattern[str] | None:
    """Case-insensitive pattern for a value, flexible about whitespace, respecting word boundaries."""
    value = value.strip()
    if len(value) < MIN_VALUE_LEN:
        return None
    parts = [re.escape(p) for p in value.split()]
    body = r"\s+".join(parts)
    if value[0].isalnum() or value[0] == "_":
        body = r"(?<![\w])" + body
    if value[-1].isalnum() or value[-1] == "_":
        body = body + r"(?![\w])"
    return re.compile(body, re.IGNORECASE)


def compile_values(values: Iterable[tuple[str, str]]) -> list[tuple[re.Pattern[str], str]]:
    out: list[tuple[re.Pattern[str], str]] = []
    seen: set[str] = set()
    for value, replacement in sorted(values, key=lambda v: len(v[0]), reverse=True):
        key = value.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        pattern = value_pattern(value)
        if pattern is not None:
            out.append((pattern, replacement))
    return out


def plan_text(
    text: str, explicit: list[tuple[int, int, str]], patterns: list[tuple[re.Pattern[str], str]]
) -> list[tuple[int, int, str]]:
    """Merge explicit spans and all value occurrences into sorted, non-overlapping spans."""
    spans = [(max(0, s), min(len(text), e), r) for s, e, r in explicit if e > s]
    for pattern, replacement in patterns:
        spans.extend((m.start(), m.end(), replacement) for m in pattern.finditer(text) if m.end() > m.start())
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    merged: list[tuple[int, int, str]] = []
    for start, end, replacement in spans:
        if merged and start < merged[-1][1]:
            prev = merged[-1]
            merged[-1] = (prev[0], max(prev[1], end), prev[2])
        else:
            merged.append((start, end, replacement))
    return merged


def apply_spans(text: str, spans: list[tuple[int, int, str]]) -> str:
    for start, end, replacement in sorted(spans, key=lambda s: s[0], reverse=True):
        text = text[:start] + replacement + text[end:]
    return text


def _by_segment(spans: list[Span]) -> dict[str, list[tuple[int, int, str]]]:
    out: dict[str, list[tuple[int, int, str]]] = {}
    for span in spans:
        out.setdefault(span.segment_id, []).append((span.start, span.end, span.replacement))
    return out


def clean_text(
    segment: Segment, explicit: dict[str, list[tuple[int, int, str]]], patterns: Any
) -> tuple[str, int]:
    spans = plan_text(segment.text, explicit.get(segment.id, []), patterns)
    return apply_spans(segment.text, spans), len(spans)


# --------------------------------------------------------------------------- XML sweep (DOCX / XLSX)


def xml_variants(value: str) -> list[str]:
    """A value as it can appear inside serialised XML (plain, escaped, with quote entities)."""
    variants = {
        value,
        xml_escape(value),
        xml_escape(value, {'"': "&quot;", "'": "&apos;"}),
        xml_escape(value, {'"': "&#34;", "'": "&#39;"}),
    }
    return sorted(variants, key=len, reverse=True)


def xml_value_patterns(values: Iterable[tuple[str, str]]) -> list[tuple[re.Pattern[str], str]]:
    out: list[tuple[re.Pattern[str], str]] = []
    for value, replacement in values:
        for variant in xml_variants(value.strip()):
            pattern = value_pattern(variant)
            if pattern is not None:
                out.append((pattern, xml_escape(replacement)))
    return out


def sweep_parts(parts: dict[str, bytes], values: list[tuple[str, str]]) -> dict[str, int]:
    """Replace remaining occurrences of redacted values in every content XML part (rels, comments, caches...)."""
    xml_patterns = xml_value_patterns(sorted(values, key=lambda v: len(v[0]), reverse=True))
    hits: dict[str, int] = {}
    for name in list(parts):
        if not (name.endswith(".xml") or name.endswith(".rels")) or NON_CONTENT_PARTS.match(name):
            continue
        try:
            text = parts[name].decode("utf-8")
        except UnicodeDecodeError:
            continue
        count = 0
        for pattern, replacement in xml_patterns:
            text, n = pattern.subn(replacement, text)
            count += n
        if count:
            parts[name] = text.encode("utf-8")
            hits[name] = count
    return hits


# --------------------------------------------------------------------------- PDF


def _rects_for(segment: Segment, start: int, end: int) -> list[tuple[float, float, float, float]]:
    boxes = segment.boxes or []
    rects: list[list[float]] = []
    for box in boxes[start:end]:
        if box is None:
            continue
        x0, y0, x1, y1 = box
        if rects:
            r = rects[-1]
            same_line = abs(r[1] - y0) < 2.5 and abs(r[3] - y1) < 2.5 and x0 >= r[0] - 1
            if same_line:
                r[0], r[1], r[2], r[3] = min(r[0], x0), min(r[1], y0), max(r[2], x1), max(r[3], y1)
                continue
        rects.append([x0, y0, x1, y1])
    return [(r[0] - 0.5, r[1] - 0.5, r[2] + 0.5, r[3] + 0.5) for r in rects]


def redact_pdf(content: bytes, plan: RedactionPlan, limits: dict[str, int]) -> RedactionOutput:
    import pymupdf

    extracted = ex.extract_pdf(content, limits["max_pdf_pages"])
    explicit = _by_segment(plan.spans)
    patterns = compile_values(plan.values)
    style = plan.options.get("style", "label")
    occurrences = 0
    doc = pymupdf.open(stream=content, filetype="pdf")
    try:
        for segment in extracted.segments:
            if segment.removed_on_export or segment.location.get("kind") != "page":
                continue
            spans = plan_text(segment.text, explicit.get(segment.id, []), patterns)
            if not spans:
                continue
            page = doc.load_page(int(segment.location["page"]))
            for start, end, replacement in spans:
                rects = _rects_for(segment, start, end)
                if rects:
                    occurrences += 1
                for rect in rects:
                    r = pymupdf.Rect(*rect)
                    label = replacement if style == "label" and r.width > 30 and r.height >= 6 else None
                    page.add_redact_annot(
                        r,
                        text=label,
                        fontsize=max(4.0, min(8.0, r.height * 0.6)),
                        fill=(0, 0, 0),
                        text_color=(1, 1, 1),
                        cross_out=False,
                    )
        for page in doc.pages():
            # Remove the text, overlapping image pixels and covered vector graphics under each redaction box.
            page.apply_redactions(
                images=pymupdf.PDF_REDACT_IMAGE_PIXELS,
                graphics=pymupdf.PDF_REDACT_LINE_ART_REMOVE_IF_COVERED,
                text=pymupdf.PDF_REDACT_TEXT_REMOVE,
            )
            for widget in list(page.widgets() or []):
                page.delete_widget(widget)
            for xref in [a.xref for a in (page.annots() or [])]:
                annot = page.load_annot(xref)
                if annot is not None:
                    page.delete_annot(annot)
        doc.scrub(
            attached_files=True,
            clean_pages=True,
            embedded_files=True,
            hidden_text=True,
            javascript=True,
            metadata=True,
            redactions=True,
            redact_images=0,
            remove_links=True,
            reset_fields=True,
            reset_responses=True,
            thumbnails=True,
            xml_metadata=True,
        )
        doc.set_metadata({})
        doc.del_xml_metadata()
        # garbage=4 rebuilds the file without unused objects, so old content streams do not survive.
        output = doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        doc.close()
    return RedactionOutput(
        content=output,
        occurrences=occurrences,
        warnings=[],
        details={"metadata_cleared": True, "annotations_removed": True, "hidden_text_removed": True},
    )


# --------------------------------------------------------------------------- DOCX

_EMPTY_CORE = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
    b'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
    b'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>'
)
_AUTHOR_ATTRS = {"author": "Author", "initials": "A", "userId": "", "providerId": "None"}


def _strip_custom_properties(parts: dict[str, bytes]) -> None:
    from lxml import etree

    if "docProps/custom.xml" not in parts:
        return
    del parts["docProps/custom.xml"]
    if "_rels/.rels" in parts:
        root = parse_xml(parts["_rels/.rels"])
        for rel in list(root):
            if (rel.get("Target") or "").lstrip("/") == "docProps/custom.xml":
                root.remove(rel)
        parts["_rels/.rels"] = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)
    if "[Content_Types].xml" in parts:
        root = parse_xml(parts["[Content_Types].xml"])
        for override in list(root):
            if (override.get("PartName") or "") == "/docProps/custom.xml":
                root.remove(override)
        parts["[Content_Types].xml"] = etree.tostring(
            root, xml_declaration=True, encoding="UTF-8", standalone=True
        )


def _clean_app_properties(parts: dict[str, bytes]) -> None:
    from lxml import etree

    if "docProps/app.xml" not in parts:
        return
    root = parse_xml(parts["docProps/app.xml"])
    for el in list(root):
        if isinstance(el.tag, str) and el.tag.split("}")[-1] in (
            "Company",
            "Manager",
            "HyperlinkBase",
            "Template",
        ):
            root.remove(el)
    parts["docProps/app.xml"] = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)


def clean_package_metadata(parts: dict[str, bytes]) -> None:
    if "docProps/core.xml" in parts:
        parts["docProps/core.xml"] = _EMPTY_CORE
    _clean_app_properties(parts)
    _strip_custom_properties(parts)


def redact_docx(content: bytes, plan: RedactionPlan) -> RedactionOutput:
    from lxml import etree

    parts = read_package(content)
    order = list(parts)
    explicit = _by_segment(plan.spans)
    patterns = compile_values(plan.values)
    occurrences = 0
    authors_cleared = 0
    for name in ex.docx_content_parts(parts):
        root = parse_xml(parts[name])
        changed = False
        for index, pm in enumerate(paragraphs(root)):
            seg_id = f"{name}#p{index}"
            spans = plan_text(pm.text, explicit.get(seg_id, []), patterns)
            if spans:
                occurrences += replace_in_paragraph(pm, spans)
                changed = True
        if plan.options.get("remove_authors", True):
            for el in root.iter():
                if not isinstance(el.tag, str):
                    continue
                for attr in list(el.attrib):
                    attr_name = attr.decode() if isinstance(attr, bytes) else attr
                    local = attr_name.split("}")[-1]
                    if local in _AUTHOR_ATTRS and el.attrib[attr] != _AUTHOR_ATTRS[local]:
                        el.attrib[attr] = _AUTHOR_ATTRS[local]
                        authors_cleared += 1
                        changed = True
        if changed:
            parts[name] = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)
    clean_package_metadata(parts)
    swept = sweep_parts(parts, plan.values)
    return RedactionOutput(
        content=write_package(parts, order),
        occurrences=occurrences,
        details={
            "metadata_cleared": True,
            "author_attributes_cleared": authors_cleared,
            "other_parts_cleaned": sorted(swept),
        },
    )


# --------------------------------------------------------------------------- XLSX

_BAD_TITLE = re.compile(r"[\[\]:*?/\\]")


def redact_xlsx(content: bytes, plan: RedactionPlan, limits: dict[str, int]) -> RedactionOutput:
    from openpyxl.comments import Comment

    extracted = ex.extract_xlsx(content, limits["max_spreadsheet_cells"])
    explicit = _by_segment(plan.spans)
    patterns = compile_values(plan.values)
    wb = ex.load_workbook(content)
    sheets = wb.worksheets
    occurrences = 0
    titles_changed: list[tuple[Any, str]] = []
    for segment in extracted.segments:
        if segment.removed_on_export:
            continue
        new_text, count = clean_text(segment, explicit, patterns)
        if not count:
            continue
        occurrences += count
        loc = segment.location
        kind = loc["kind"]
        if kind == "sheet_title":
            titles_changed.append((sheets[loc["sheet"]], new_text))
        elif kind == "cell":
            cell = sheets[loc["sheet"]][loc["cell"]]
            cell.value = new_text
            if new_text.startswith("="):
                cell.data_type = "s"  # keep the cleaned formula text as text; never evaluate edited formulas
        elif kind == "comment":
            cell = sheets[loc["sheet"]][loc["cell"]]
            cell.comment = Comment(new_text, "Author")
        elif kind == "hyperlink":
            sheets[loc["sheet"]][loc["cell"]].hyperlink = None
        elif kind == "header_footer":
            hf = getattr(sheets[loc["sheet"]], loc["hf"])
            getattr(hf, loc["pos"]).text = new_text
        elif kind == "defined_name":
            wb.defined_names[loc["name"]].attr_text = new_text
    existing = {ws.title for ws in sheets}
    for i, (ws, title) in enumerate(titles_changed):
        clean = _BAD_TITLE.sub("", title).strip()[:31] or f"Sheet{i + 1}"
        candidate, n = clean, 1
        while candidate in existing and candidate != ws.title:
            n += 1
            candidate = f"{clean[:28]}-{n}"
        existing.discard(ws.title)
        ws.title = candidate
        existing.add(candidate)
    # Comment authors are personal data too.
    for ws in sheets:
        for row in ws.iter_rows():
            for cell in row:
                if cell.comment is not None and cell.comment.author != "Author":
                    cell.comment = Comment(cell.comment.text, "Author")
    props = wb.properties
    for attr in (
        "creator",
        "lastModifiedBy",
        "title",
        "subject",
        "description",
        "keywords",
        "category",
        "identifier",
        "contentStatus",
        "version",
        "revision",
        "language",
    ):
        with contextlib.suppress(TypeError, ValueError):
            setattr(props, attr, None)
    buffer = io.BytesIO()
    wb.save(buffer)
    parts = read_package(buffer.getvalue())
    order = list(parts)
    clean_package_metadata(parts)
    swept = sweep_parts(parts, plan.values)
    return RedactionOutput(
        content=write_package(parts, order),
        occurrences=occurrences,
        details={
            "metadata_cleared": True,
            "other_parts_cleaned": sorted(swept),
            "hidden_sheets_processed": extracted.properties.get("hidden_sheets", 0),
        },
    )


# --------------------------------------------------------------------------- CSV / TXT


def neutralize_formula(value: str) -> str:
    if value and value.startswith(FORMULA_START) and not _NUMBER.match(value.strip()):
        return "'" + value
    return value


def redact_csv(content: bytes, plan: RedactionPlan) -> RedactionOutput:
    rows, delimiter, encoding = ex.read_csv(content)
    explicit = _by_segment(plan.spans)
    patterns = compile_values(plan.values)
    neutralize = plan.options.get("neutralize_formulas", True)
    occurrences = 0
    neutralized = 0
    out_rows: list[list[str]] = []
    for r, row in enumerate(rows):
        new_row: list[str] = []
        for c, value in enumerate(row):
            seg = Segment(id=f"csv:{r}:{c}", text=value, label="")
            new_value, count = clean_text(seg, explicit, patterns)
            occurrences += count
            if neutralize:
                safe = neutralize_formula(new_value)
                neutralized += safe != new_value
                new_value = safe
            new_row.append(new_value)
        out_rows.append(new_row)
    text_probe = content[:100_000]
    terminator = "\r\n" if b"\r\n" in text_probe else "\n"
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=delimiter, lineterminator=terminator, quoting=csv.QUOTE_MINIMAL)
    writer.writerows(out_rows)
    data = buffer.getvalue().encode("utf-8")
    if encoding == "utf-8-sig":
        data = b"\xef\xbb\xbf" + data
    return RedactionOutput(
        content=data,
        occurrences=occurrences,
        details={"delimiter": delimiter, "formulas_neutralized": neutralized, "encoding": "utf-8"},
    )


def redact_txt(content: bytes, plan: RedactionPlan) -> RedactionOutput:
    from app.documents.formats import decode_text

    text, encoding = decode_text(content)
    explicit = _by_segment(plan.spans)
    patterns = compile_values(plan.values)
    occurrences = 0
    pieces: list[str] = []
    for offset, chunk in ex.txt_chunks(text):
        seg = Segment(id=f"txt:{offset}", text=chunk, label="")
        cleaned, count = clean_text(seg, explicit, patterns)
        occurrences += count
        pieces.append(cleaned)
    result = "".join(pieces)
    # A value split across two chunks is caught by a final pass over the whole text.
    final_spans = plan_text(result, [], patterns)
    if final_spans:
        occurrences += len(final_spans)
        result = apply_spans(result, final_spans)
    data = result.encode("utf-8")
    if encoding == "utf-8-sig":
        data = b"\xef\xbb\xbf" + data
    return RedactionOutput(content=data, occurrences=occurrences, details={"encoding": "utf-8"})


def redact(fmt: str, content: bytes, plan: RedactionPlan, limits: dict[str, int]) -> RedactionOutput:
    if fmt == "pdf":
        return redact_pdf(content, plan, limits)
    if fmt == "docx":
        return redact_docx(content, plan)
    if fmt == "xlsx":
        return redact_xlsx(content, plan, limits)
    if fmt == "csv":
        return redact_csv(content, plan)
    if fmt == "txt":
        return redact_txt(content, plan)
    raise ValueError("unsupported format")
