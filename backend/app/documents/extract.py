"""Text extraction with locations, per format. Runs inside the isolated parser process.

Every function is deterministic for the same input bytes: redaction re-runs the same extraction to find the same
segments again (segment ids are stable).
"""

from __future__ import annotations

import csv
import io
import re
from datetime import date, datetime, time
from typing import Any

from app.documents.formats import ValidationError, decode_text
from app.documents.ooxml import NON_CONTENT_PARTS, paragraphs, parse_xml, read_package
from app.documents.segments import Extracted, Segment

TXT_CHUNK = 20_000


# --------------------------------------------------------------------------- PDF


def _pdf_page_segment(page: Any, number: int) -> Segment | None:
    raw = page.get_text("rawdict", flags=0, sort=True)
    chars: list[str] = []
    boxes: list[tuple[float, float, float, float] | None] = []
    first_block = True
    for block in raw.get("blocks", []):
        if block.get("type") != 0:
            continue
        if not first_block:
            chars.append("\n\n")
            boxes.append(None)
        first_block = False
        first_line = True
        for line in block.get("lines", []):
            if not first_line:
                chars.append("\n")
                boxes.append(None)
            first_line = False
            for span in line.get("spans", []):
                for ch in span.get("chars", []):
                    c = ch.get("c", "")
                    if not c:
                        continue
                    for single in c:
                        chars.append(single)
                        x0, y0, x1, y1 = ch["bbox"]
                        boxes.append((float(x0), float(y0), float(x1), float(y1)))
    # "\n\n" was appended as one list item: expand so that len(text) == len(boxes)
    text_parts: list[str] = []
    flat_boxes: list[tuple[float, float, float, float] | None] = []
    for piece, box in zip(chars, boxes, strict=True):
        for c in piece:
            text_parts.append(c)
            flat_boxes.append(box)
    text = "".join(text_parts)
    if not text.strip():
        return None
    return Segment(
        id=f"page:{number}",
        text=text,
        label=f"Page {number + 1}",
        location={"kind": "page", "page": number},
        boxes=flat_boxes,
    )


def extract_pdf(content: bytes, max_pages: int) -> Extracted:
    import pymupdf

    try:
        doc = pymupdf.open(stream=content, filetype="pdf")
    except Exception as exc:
        raise ValidationError("The PDF could not be opened (damaged or not a PDF).") from exc
    with doc:
        if doc.needs_pass or doc.is_encrypted:
            raise ValidationError("Password-protected PDFs are not supported. Remove the password first.")
        if doc.page_count > max_pages:
            raise ValidationError(f"The PDF has {doc.page_count} pages; the limit is {max_pages}.")
        segments: list[Segment] = []
        no_text_pages = 0
        image_pages = 0
        annotations = 0
        widgets = 0
        for number in range(doc.page_count):
            page = doc.load_page(number)
            segment = _pdf_page_segment(page, number)
            has_images = bool(page.get_images(full=False))
            if has_images:
                image_pages += 1
            if segment is None:
                if has_images:
                    no_text_pages += 1
            else:
                segments.append(segment)
            notes: list[str] = []
            for annot in page.annots() or []:
                annotations += 1
                info = annot.info or {}
                for key in ("content", "title", "subject"):
                    value = (info.get(key) or "").strip()
                    if value:
                        notes.append(value)
            for widget in page.widgets() or []:
                widgets += 1
                value = widget.field_value
                if isinstance(value, str) and value.strip():
                    notes.append(value.strip())
            if notes:
                segments.append(
                    Segment(
                        id=f"annots:{number}",
                        text="\n".join(notes),
                        label=f"Page {number + 1} comments / form fields",
                        location={"kind": "annotations", "page": number},
                        removed_on_export=True,
                    )
                )
        meta = {k: v for k, v in (doc.metadata or {}).items() if v and k not in ("format", "encryption")}
        xmp = doc.get_xml_metadata() or ""
        meta_text = "\n".join(f"{k}: {v}" for k, v in meta.items())
        if xmp.strip():
            meta_text += "\n" + re.sub(r"<[^>]+>", " ", xmp)
        if meta_text.strip():
            segments.append(
                Segment(
                    id="metadata",
                    text=meta_text,
                    label="Document properties (metadata)",
                    location={"kind": "metadata"},
                    removed_on_export=True,
                )
            )
        props = {
            "pages": doc.page_count,
            "pages_without_text": no_text_pages,
            "pages_with_images": image_pages,
            "annotations": annotations,
            "form_fields": widgets,
            "has_metadata": bool(meta) or bool(xmp.strip()),
            "embedded_files": doc.embfile_count(),
        }
    warnings: list[str] = []
    if no_text_pages:
        warnings.append(
            f"{no_text_pages} page(s) contain images but no text layer (probably scanned). Text in images is not "
            "detected (no OCR); review those pages manually."
        )
    elif image_pages:
        warnings.append(f"{image_pages} page(s) contain images, which are not inspected for text.")
    if annotations or widgets:
        warnings.append("Comments, annotations and form fields are removed from redacted exports.")
    return Extracted(segments=segments, properties=props, warnings=warnings)


# --------------------------------------------------------------------------- DOCX


def _docx_part_label(name: str) -> str:
    base = name.rsplit("/", 1)[-1].removesuffix(".xml")
    if name == "word/document.xml":
        return "Body"
    for prefix, label in (("header", "Header"), ("footer", "Footer")):
        if base.startswith(prefix):
            return f"{label} {base[len(prefix) :] or ''}".strip()
    return {
        "footnotes": "Footnotes",
        "endnotes": "Endnotes",
        "comments": "Comments",
        "commentsExtended": "Comments",
        "people": "Reviewers",
        "glossary/document": "Glossary",
    }.get(base, base.replace("_", " ").title())


def docx_content_parts(parts: dict[str, bytes]) -> list[str]:
    names = [
        n
        for n in parts
        if n.startswith("word/")
        and n.endswith(".xml")
        and not NON_CONTENT_PARTS.match(n)
        and "/_rels/" not in n
        and not n.startswith("word/theme/")
    ]
    priority = {"word/document.xml": 0}
    return sorted(names, key=lambda n: (priority.get(n, 1), n))


def extract_docx(content: bytes) -> Extracted:
    try:
        parts = read_package(content)
    except Exception as exc:
        raise ValidationError("The DOCX file could not be read.") from exc
    segments: list[Segment] = []
    warnings: list[str] = []
    paragraphs_total = 0
    tracked = False
    for name in docx_content_parts(parts):
        try:
            root = parse_xml(parts[name])
        except Exception as exc:
            raise ValidationError("The DOCX file contains invalid XML.") from exc
        label = _docx_part_label(name)
        if b"w:del " in parts[name] or b"<w:del>" in parts[name] or b"w:ins " in parts[name]:
            tracked = True
        for index, pm in enumerate(paragraphs(root)):
            if not pm.text.strip():
                continue
            paragraphs_total += 1
            where = "table cell" if pm.in_table else "paragraph"
            segments.append(
                Segment(
                    id=f"{name}#p{index}",
                    text=pm.text,
                    label=f"{label}, {where} {index + 1}",
                    location={"kind": "paragraph", "part": name, "paragraph": index, "table": pm.in_table},
                )
            )
    meta_lines: list[str] = []
    for name in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"):
        if name in parts:
            try:
                root = parse_xml(parts[name])
            except Exception:
                warnings.append(f"Document property part {name} could not be read; it is removed on export.")
                continue
            for el in root.iter():
                if isinstance(el.tag, str) and el.text and el.text.strip() and len(el) == 0:
                    meta_lines.append(f"{el.tag.split('}')[-1]}: {el.text.strip()}")
    if meta_lines:
        segments.append(
            Segment(
                id="metadata",
                text="\n".join(meta_lines),
                label="Document properties (metadata)",
                location={"kind": "metadata"},
                removed_on_export=True,
            )
        )
    if tracked:
        warnings.append(
            "The document contains tracked changes. Deleted and inserted text is scanned and redacted too."
        )
    return Extracted(
        segments=segments,
        properties={
            "paragraphs": paragraphs_total,
            "tracked_changes": tracked,
            "has_metadata": bool(meta_lines),
        },
        warnings=warnings,
    )


# --------------------------------------------------------------------------- XLSX


def cell_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return value.date().isoformat() if value.time() == time(0) else value.isoformat(sep=" ")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() and abs(value) < 1e15 else repr(value)
    if isinstance(value, int):
        return str(value)
    text = str(value)
    return text if text.strip() else None


def _sheet_headers(ws: Any) -> dict[int, str]:
    headers: dict[int, str] = {}
    first = next(ws.iter_rows(min_row=1, max_row=1), ())
    for cell in first:
        text = cell_text(cell.value)
        if text and not text.startswith("="):
            headers[cell.column] = text[:60]
    return headers


def load_workbook(content: bytes) -> Any:
    import openpyxl

    return openpyxl.load_workbook(io.BytesIO(content), data_only=False, keep_links=True, keep_vba=False)


def extract_xlsx(content: bytes, max_cells: int) -> Extracted:
    try:
        wb = load_workbook(content)
    except Exception as exc:
        raise ValidationError("The XLSX workbook could not be read (damaged or unsupported).") from exc
    segments: list[Segment] = []
    cells = 0
    hidden_sheets: list[str] = []
    hidden_rows = 0
    hidden_cols = 0
    for sheet_index, ws in enumerate(wb.worksheets):
        state = ws.sheet_state
        if state != "visible":
            hidden_sheets.append(ws.title)
        sheet_label = f"Sheet {ws.title!r}" + (f" ({state})" if state != "visible" else "")
        segments.append(
            Segment(
                id=f"title:{sheet_index}",
                text=ws.title,
                label=f"{sheet_label} name",
                location={"kind": "sheet_title", "sheet": sheet_index},
            )
        )
        hidden_rows += sum(1 for dim in ws.row_dimensions.values() if dim.hidden)
        hidden_cols += sum(1 for dim in ws.column_dimensions.values() if dim.hidden)
        headers = _sheet_headers(ws)
        for row in ws.iter_rows():
            for cell in row:
                if getattr(cell, "value", None) is None and getattr(cell, "comment", None) is None:
                    continue
                cells += 1
                if cells > max_cells:
                    raise ValidationError(f"The workbook has more than {max_cells} non-empty cells.")
                coord = cell.coordinate
                hidden = bool(
                    ws.row_dimensions[cell.row].hidden or ws.column_dimensions[cell.column_letter].hidden
                )
                where = f"{sheet_label} cell {coord}" + (" (hidden row/column)" if hidden else "")
                header = headers.get(cell.column, "") if cell.row > 1 else ""
                text = cell_text(cell.value)
                if text:
                    segments.append(
                        Segment(
                            id=f"cell:{sheet_index}:{coord}",
                            text=text,
                            label=where,
                            prefix=f"{header}: " if header else "",
                            location={
                                "kind": "cell",
                                "sheet": sheet_index,
                                "cell": coord,
                                "hidden": hidden,
                                "formula": text.startswith("="),
                            },
                        )
                    )
                if cell.comment is not None and cell.comment.text:
                    segments.append(
                        Segment(
                            id=f"comment:{sheet_index}:{coord}",
                            text=cell.comment.text,
                            label=f"{where} comment",
                            location={"kind": "comment", "sheet": sheet_index, "cell": coord},
                        )
                    )
                if cell.hyperlink is not None and cell.hyperlink.target:
                    segments.append(
                        Segment(
                            id=f"link:{sheet_index}:{coord}",
                            text=cell.hyperlink.target,
                            label=f"{where} hyperlink",
                            location={"kind": "hyperlink", "sheet": sheet_index, "cell": coord},
                        )
                    )
        for hf_name in ("oddHeader", "oddFooter", "evenHeader", "evenFooter", "firstHeader", "firstFooter"):
            hf = getattr(ws, hf_name, None)
            if hf is None:
                continue
            for pos in ("left", "center", "right"):
                part = getattr(hf, pos, None)
                if part is not None and part.text:
                    segments.append(
                        Segment(
                            id=f"hf:{sheet_index}:{hf_name}:{pos}",
                            text=part.text,
                            label=f"{sheet_label} {hf_name} ({pos})",
                            location={
                                "kind": "header_footer",
                                "sheet": sheet_index,
                                "hf": hf_name,
                                "pos": pos,
                            },
                        )
                    )
    for name, defined in list(wb.defined_names.items()):
        value = getattr(defined, "attr_text", None)
        if value:
            segments.append(
                Segment(
                    id=f"name:{name}",
                    text=str(value),
                    label=f"Defined name {name!r}",
                    location={"kind": "defined_name", "name": name},
                )
            )
    props = wb.properties
    meta = {
        k: getattr(props, k, None)
        for k in ("creator", "lastModifiedBy", "title", "subject", "description", "keywords", "category")
    }
    meta_text = "\n".join(f"{k}: {v}" for k, v in meta.items() if v)
    if meta_text:
        segments.append(
            Segment(
                id="metadata",
                text=meta_text,
                label="Workbook properties (metadata)",
                location={"kind": "metadata"},
                removed_on_export=True,
            )
        )
    warnings: list[str] = []
    if hidden_sheets:
        warnings.append(
            f"{len(hidden_sheets)} hidden sheet(s) were scanned as well; their content is redacted like any other."
        )
    if hidden_rows or hidden_cols:
        warnings.append("Hidden rows or columns were scanned as well.")
    return Extracted(
        segments=segments,
        properties={
            "sheets": len(wb.worksheets),
            "hidden_sheets": len(hidden_sheets),
            "hidden_rows": hidden_rows,
            "hidden_columns": hidden_cols,
            "cells": cells,
            "has_metadata": bool(meta_text),
        },
        warnings=warnings,
    )


# --------------------------------------------------------------------------- CSV / TXT


def sniff_delimiter(text: str) -> str:
    sample = text[:50_000]
    try:
        return csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
    except csv.Error:
        return ","


def read_csv(content: bytes) -> tuple[list[list[str]], str, str]:
    text, encoding = decode_text(content)
    delimiter = sniff_delimiter(text)
    csv.field_size_limit(10 * 1024 * 1024)
    rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter))
    return rows, delimiter, encoding


def extract_csv(content: bytes, max_cells: int) -> Extracted:
    try:
        rows, delimiter, encoding = read_csv(content)
    except csv.Error as exc:
        raise ValidationError("The CSV file could not be parsed.") from exc
    headers = rows[0] if rows else []
    segments: list[Segment] = []
    cells = 0
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            if not value.strip():
                continue
            cells += 1
            if cells > max_cells:
                raise ValidationError(f"The CSV has more than {max_cells} non-empty cells.")
            header = headers[c].strip()[:60] if r > 0 and c < len(headers) else ""
            col = f"column {header!r}" if header else f"column {c + 1}"
            segments.append(
                Segment(
                    id=f"csv:{r}:{c}",
                    text=value,
                    label=f"Row {r + 1}, {col}",
                    prefix=f"{header}: " if header else "",
                    location={"kind": "cell", "row": r, "column": c},
                )
            )
    return Extracted(
        segments=segments,
        properties={
            "rows": len(rows),
            "columns": max((len(r) for r in rows), default=0),
            "delimiter": delimiter,
            "encoding": encoding,
            "cells": cells,
        },
    )


def txt_chunks(text: str) -> list[tuple[int, str]]:
    """(offset, chunk) pieces of at most ~TXT_CHUNK characters, split at line ends."""
    chunks: list[tuple[int, str]] = []
    pos = 0
    while pos < len(text):
        end = min(len(text), pos + TXT_CHUNK)
        if end < len(text):
            newline = text.rfind("\n", pos, end)
            if newline > pos:
                end = newline + 1
        chunks.append((pos, text[pos:end]))
        pos = end
    return chunks


def extract_txt(content: bytes) -> Extracted:
    text, encoding = decode_text(content)
    segments: list[Segment] = []
    line = 0
    for offset, chunk in txt_chunks(text):
        segments.append(
            Segment(
                id=f"txt:{offset}",
                text=chunk,
                label=f"Line {line + 1}",
                location={"kind": "text", "offset": offset, "first_line": line},
            )
        )
        line += chunk.count("\n")
    return Extracted(segments=segments, properties={"encoding": encoding, "characters": len(text)})


# --------------------------------------------------------------------------- entry point


def extract(fmt: str, content: bytes, limits: dict[str, int]) -> Extracted:
    if fmt == "pdf":
        return extract_pdf(content, limits["max_pdf_pages"])
    if fmt == "docx":
        return extract_docx(content)
    if fmt == "xlsx":
        return extract_xlsx(content, limits["max_spreadsheet_cells"])
    if fmt == "csv":
        return extract_csv(content, limits["max_spreadsheet_cells"])
    if fmt == "txt":
        return extract_txt(content)
    raise ValidationError("Unsupported format")
