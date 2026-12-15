"""Post-redaction verification. Runs inside the isolated parser process.

The exported file is re-opened and searched, independently of how it was produced, for every value that was meant
to be removed:

* text extraction (the same extractor used for scanning, so every part that is scanned is also verified);
* PDF: a second, plain-text extraction path, MuPDF's own search, every PDF object and decompressed stream
  (metadata, XMP, annotations, form fields, JavaScript, attachments), document metadata and XMP;
* DOCX/XLSX: every part of the ZIP package (including styles, settings and relationship files), and the
  document properties;
* CSV/TXT: the whole decoded text.

The report never contains the values themselves, only where a leak was found. If any check fails the export is
discarded.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any

from app.documents import extract as ex
from app.documents.redact import MIN_VALUE_LEN, value_pattern, xml_variants
from app.documents.segments import VerificationReport


def _patterns(values: list[str]) -> list[re.Pattern[str]]:
    out: list[re.Pattern[str]] = []
    for value in sorted({v.strip() for v in values if v and v.strip()}, key=len, reverse=True):
        pattern = value_pattern(value)
        if pattern is not None:
            out.append(pattern)
    return out


def _xml_patterns(values: list[str]) -> list[re.Pattern[str]]:
    out: list[re.Pattern[str]] = []
    for value in {v.strip() for v in values if v and v.strip()}:
        for variant in xml_variants(value):
            pattern = value_pattern(variant)
            if pattern is not None:
                out.append(pattern)
    return out


def _hits(text: str, patterns: list[re.Pattern[str]]) -> int:
    return sum(1 for p in patterns if p.search(text))


class _Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.leaks = 0
        self.locations: list[str] = []

    def check(
        self, name: str, passed: bool, detail: str = "", leaks: int = 0, where: list[str] | None = None
    ) -> None:
        self.checks.append({"name": name, "passed": passed, "detail": detail})
        if not passed:
            self.leaks += max(leaks, 1)
            self.locations.extend((where or [])[:50])

    def result(self) -> VerificationReport:
        return VerificationReport(
            passed=all(c["passed"] for c in self.checks),
            checks=self.checks,
            leaks=self.leaks,
            leak_locations=sorted(set(self.locations))[:100],
        )


def _check_segments(report: _Report, segments: list[Any], patterns: list[re.Pattern[str]]) -> None:
    where = [s.label for s in segments if _hits(s.text, patterns)]
    report.check(
        "Text extraction finds no redacted value",
        not where,
        f"{len(segments)} text segments re-extracted from the exported file",
        leaks=len(where),
        where=where,
    )


def verify_pdf(content: bytes, values: list[str], limits: dict[str, int]) -> VerificationReport:
    import pymupdf

    report = _Report()
    patterns = _patterns(values)
    extracted = ex.extract_pdf(content, limits["max_pdf_pages"])
    _check_segments(report, extracted.segments, patterns)
    doc = pymupdf.open(stream=content, filetype="pdf")
    try:
        plain_hits: list[str] = []
        search_hits: list[str] = []
        for page in doc.pages():
            text = page.get_text("text")
            if _hits(text, patterns):
                plain_hits.append(f"Page {page.number + 1}")
            for value in values:
                if len(value.strip()) >= MIN_VALUE_LEN and page.search_for(value.strip()):
                    search_hits.append(f"Page {page.number + 1}")
                    break
        report.check(
            "Plain-text extraction finds no redacted value",
            not plain_hits,
            leaks=len(plain_hits),
            where=plain_hits,
        )
        report.check(
            "PDF search finds no redacted value", not search_hits, leaks=len(search_hits), where=search_hits
        )
        object_hits: list[str] = []
        for xref in range(1, doc.xref_length()):
            try:
                source = doc.xref_object(xref, compressed=False) or ""
            except Exception:
                source = ""
            stream_text = ""
            try:
                if doc.xref_is_stream(xref):
                    raw = doc.xref_stream(xref) or b""
                    stream_text = raw.decode("latin-1")
                    if raw.startswith(b"\xfe\xff"):
                        stream_text += raw.decode("utf-16-be", "ignore")
            except Exception:
                stream_text = ""
            if _hits(source, patterns) or _hits(stream_text, patterns):
                object_hits.append(f"PDF object {xref}")
        report.check(
            "No PDF object or stream contains a redacted value",
            not object_hits,
            f"{doc.xref_length() - 1} objects inspected (metadata, annotations, fields, scripts, attachments)",
            leaks=len(object_hits),
            where=object_hits,
        )
        meta = {k: v for k, v in (doc.metadata or {}).items() if v and k not in ("format", "encryption")}
        report.check(
            "Document metadata is empty",
            not meta,
            ", ".join(sorted(meta)) if meta else "",
            where=["Metadata"],
        )
        report.check(
            "XMP metadata removed", not (doc.get_xml_metadata() or "").strip(), where=["XMP metadata"]
        )
        annots = sum(1 for page in doc.pages() for _ in (page.annots() or []))
        widgets = sum(1 for page in doc.pages() for _ in (page.widgets() or []))
        report.check(
            "No annotations or form fields", annots == 0 and widgets == 0, where=["Annotations / form fields"]
        )
        report.check("No embedded files", doc.embfile_count() == 0, where=["Embedded files"])
    finally:
        doc.close()
    return report.result()


def _verify_package(report: _Report, content: bytes, values: list[str]) -> None:
    xml_patterns = _xml_patterns(values)
    hits: list[str] = []
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        for info in archive.infolist():
            data = archive.read(info.filename)
            text = data.decode("utf-8", "ignore")
            if _hits(text, xml_patterns):
                hits.append(f"Package part {info.filename}")
        core = (
            archive.read("docProps/core.xml").decode("utf-8", "ignore")
            if "docProps/core.xml" in archive.namelist()
            else ""
        )
        custom = "docProps/custom.xml" in archive.namelist()
    report.check(
        "No part of the file package contains a redacted value",
        not hits,
        "every XML part checked, including relationships, comments, styles and caches",
        leaks=len(hits),
        where=hits,
    )
    has_people = bool(re.search(r"<(dc:creator|cp:lastModifiedBy)>[^<]+<", core))
    report.check(
        "Author and last-modified-by properties removed", not has_people, where=["docProps/core.xml"]
    )
    report.check("Custom document properties removed", not custom, where=["docProps/custom.xml"])


def verify_docx(content: bytes, values: list[str]) -> VerificationReport:
    import docx

    report = _Report()
    patterns = _patterns(values)
    try:
        docx.Document(io.BytesIO(content))
        report.check("The exported DOCX opens correctly", True)
    except Exception:
        report.check("The exported DOCX opens correctly", False, where=["File structure"])
    extracted = ex.extract_docx(content)
    _check_segments(report, extracted.segments, patterns)
    _verify_package(report, content, values)
    return report.result()


def verify_xlsx(content: bytes, values: list[str], limits: dict[str, int]) -> VerificationReport:
    report = _Report()
    patterns = _patterns(values)
    try:
        extracted = ex.extract_xlsx(content, limits["max_spreadsheet_cells"])
        report.check(
            "The exported XLSX opens correctly", True, f"{extracted.properties.get('sheets', 0)} sheets"
        )
    except Exception:
        report.check("The exported XLSX opens correctly", False, where=["File structure"])
        return report.result()
    _check_segments(report, extracted.segments, patterns)
    _verify_package(report, content, values)
    return report.result()


def verify_text(fmt: str, content: bytes, values: list[str], limits: dict[str, int]) -> VerificationReport:
    from app.documents.formats import decode_text

    report = _Report()
    patterns = _patterns(values)
    text, _ = decode_text(content)
    lines = [f"Line {i + 1}" for i, line in enumerate(text.split("\n")) if _hits(line, patterns)]
    whole = _hits(text, patterns)
    report.check(
        "The exported text contains no redacted value",
        not lines and not whole,
        f"{len(text)} characters checked",
        leaks=max(len(lines), whole),
        where=lines or (["Text spanning several lines"] if whole else []),
    )
    if fmt == "csv":
        extracted = ex.extract_csv(content, limits["max_spreadsheet_cells"])
        _check_segments(report, extracted.segments, patterns)
    return report.result()


def verify(fmt: str, content: bytes, values: list[str], limits: dict[str, int]) -> VerificationReport:
    short = sum(1 for v in values if 0 < len(v.strip()) < MIN_VALUE_LEN)
    if fmt == "pdf":
        result = verify_pdf(content, values, limits)
    elif fmt == "docx":
        result = verify_docx(content, values)
    elif fmt == "xlsx":
        result = verify_xlsx(content, values, limits)
    else:
        result = verify_text(fmt, content, values, limits)
    if short:
        result.checks.append(
            {
                "name": "Very short values",
                "passed": True,
                "detail": f"{short} value(s) shorter than {MIN_VALUE_LEN} characters were redacted at their "
                "positions only and cannot be searched for reliably.",
            }
        )
    return result
