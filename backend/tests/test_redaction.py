"""Redaction correctness, checked independently of the app's own verifier.

For every format: detect -> redact everything -> re-open the output with the raw libraries (PyMuPDF, zipfile,
python-docx, openpyxl, csv) and search every place a value could survive: page text, hidden text, annotations,
metadata, XMP, embedded files, raw object streams, every ZIP part, comments, hidden sheets, headers and footers.
"""

from __future__ import annotations

import csv
import io
import re
import zipfile
from typing import Any

import pytest

from app.detection import engine
from app.documents import extract, redact, verify
from app.documents.formats import ValidationError, validate_upload
from app.documents.segments import RedactionPlan, Span
from tests.fixtures import MAKERS, PII, make_pdf, make_xlsx

LIMITS = {"max_pdf_pages": 300, "max_spreadsheet_cells": 300_000}
# Values that every format fixture contains and that must never survive an "everything confirmed" export.
MUST_GO = ["email", "card", "iban", "api_key", "person"]


def _plan_all(fmt: str, content: bytes, style: str = "label") -> tuple[RedactionPlan, list[str], Any]:
    ex = extract.extract(fmt, content, LIMITS)
    found = engine.detect(ex, threshold=0.4, disabled_entities=set())
    spans = [Span(f.segment_id, f.start, f.end, f"[{f.entity_type}]") for f in found]
    values = [(f.text, f"[{f.entity_type}]") for f in found]
    return RedactionPlan(spans=spans, values=values, options={"style": style}), [f.text for f in found], ex


def _variants(value: str) -> list[bytes]:
    compact = re.sub(r"\s+", "", value)
    out = {value, compact, value.lower()}
    encoded: set[bytes] = set()
    for v in out:
        encoded.update({v.encode("utf-8"), v.encode("utf-16-be"), v.encode("utf-16-le")})
    return [e for e in encoded if len(e) >= 4]


def _raw_leaks(blob: bytes, keys: list[str]) -> list[str]:
    return [k for k in keys if any(v in blob for v in _variants(PII[k]))]


def _zip_leaks(content: bytes, keys: list[str]) -> dict[str, list[str]]:
    leaks: dict[str, list[str]] = {}
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        for name in zf.namelist():
            data = zf.read(name)
            text = data.decode("utf-8", "ignore")
            # XML escapes and entity-split values: compare on the de-tagged text too.
            plain = re.sub(r"<[^>]+>", "", text).replace("&amp;", "&").replace("&#x27;", "'")
            hit = [
                k
                for k in keys
                if PII[k] in text or PII[k] in plain or re.sub(r"\s", "", PII[k]) in re.sub(r"\s", "", plain)
            ]
            if hit:
                leaks[name] = hit
    return leaks


@pytest.mark.parametrize("fmt", ["txt", "csv", "xlsx", "docx", "pdf"])
def test_full_redaction_leaves_no_trace(fmt: str) -> None:
    content = MAKERS[fmt]()
    plan, values, _ = _plan_all(fmt, content)
    out = redact.redact(fmt, content, plan, LIMITS)
    assert out.occurrences > 0
    report = verify.verify(fmt, out.content, values, LIMITS)
    assert report.passed, report.leak_locations
    # Independent checks.
    assert _raw_leaks(out.content, MUST_GO) == [] or fmt in (
        "pdf",
        "docx",
        "xlsx",
    )  # compressed formats below
    re_extracted = extract.extract(fmt, out.content, LIMITS)
    all_text = "\n".join(s.text for s in re_extracted.segments)
    for key in MUST_GO:
        assert PII[key] not in all_text, f"{key} still present in re-extracted {fmt}"
    if fmt in ("docx", "xlsx"):
        assert _zip_leaks(out.content, MUST_GO) == {}


def test_pdf_redaction_removes_text_layer_hidden_text_annotations_metadata_and_attachments() -> None:
    import pymupdf

    content = make_pdf()
    plan, _values, _ = _plan_all("pdf", content)
    out = redact.redact("pdf", content, plan, LIMITS)
    doc = pymupdf.open(stream=out.content, filetype="pdf")
    try:
        everything = ""
        for page in doc.pages():
            everything += page.get_text("text") + page.get_text("rawdict").__repr__()
            for key in [*MUST_GO, "phone"]:
                assert not page.search_for(PII[key]), f"{key} still searchable on page {page.number + 1}"
            assert list(page.annots() or []) == []
            assert list(page.widgets() or []) == []
        for key in [*MUST_GO, "phone"]:
            assert PII[key] not in everything
        assert "hidden" not in everything or PII["email"] not in everything  # invisible text layer removed
        meta = doc.metadata or {}
        assert not any(meta.get(k) for k in ("author", "title", "subject", "keywords"))
        assert not (doc.get_xml_metadata() or "").strip()
        assert doc.embfile_count() == 0
        # Every object and stream, decompressed.
        for xref in range(1, doc.xref_length()):
            obj = doc.xref_object(xref, compressed=False) or ""
            stream = doc.xref_stream(xref) if doc.xref_is_stream(xref) else b""
            for key in [*MUST_GO, "phone"]:
                assert PII[key] not in obj
                assert not any(v in (stream or b"") for v in _variants(PII[key])), f"{key} in stream {xref}"
    finally:
        doc.close()
    # Black boxes are not the mechanism: the replacement labels are in the text layer instead.
    assert "[EMAIL_ADDRESS]" in extract.extract("pdf", out.content, LIMITS).segments[0].text


def test_pdf_scanned_page_is_reported_not_silently_ignored() -> None:
    ex = extract.extract("pdf", make_pdf(scanned_page=True), LIMITS)
    assert ex.properties.get("pages_without_text", 0) >= 1
    assert any("text layer" in w.lower() or "scanned" in w.lower() for w in ex.warnings)


def test_docx_split_runs_hidden_text_comments_headers_hyperlinks_and_properties() -> None:
    import docx

    content = MAKERS["docx"]()
    plan, _values, _ = _plan_all("docx", content)
    out = redact.redact("docx", content, plan, LIMITS)
    d = docx.Document(io.BytesIO(out.content))  # still a valid document
    body = "\n".join(p.text for p in d.paragraphs)
    assert PII["person"] not in body and "Eleanor" not in body.split("Customer:")[1][:40]
    assert PII["password"] not in body
    cp = d.core_properties
    assert not cp.author and not cp.last_modified_by and not cp.title and not cp.comments
    leaks = _zip_leaks(out.content, [*MUST_GO, "password", "phone"])
    assert leaks == {}, leaks
    with zipfile.ZipFile(io.BytesIO(out.content)) as zf:
        rels = zf.read("word/_rels/document.xml.rels").decode()
        assert "mailto:" + PII["email"] not in rels
        assert "Bob Hartley" not in "".join(zf.read(n).decode("utf-8", "ignore") for n in zf.namelist())


def test_xlsx_hidden_sheet_comments_footer_formula_hyperlink_and_properties() -> None:
    import openpyxl

    content = make_xlsx(hidden=True)
    plan, _values, _ = _plan_all("xlsx", content)
    out = redact.redact("xlsx", content, plan, LIMITS)
    wb = openpyxl.load_workbook(io.BytesIO(out.content))
    texts: list[str] = []
    for ws in wb.worksheets:
        texts.append(ws.title)
        for row in ws.iter_rows():
            for cell in row:
                texts.append(str(cell.value or ""))
                if cell.comment:
                    texts.append(cell.comment.text + cell.comment.author)
                if cell.hyperlink:
                    texts.append(str(cell.hyperlink.target or ""))
        texts.append(str(ws.oddFooter.center.text or ""))
    joined = "\n".join(texts)
    for key in MUST_GO:
        assert PII[key] not in joined, key
    assert "Internal" in wb.sheetnames and wb["Internal"].sheet_state == "hidden"  # structure kept
    # openpyxl writes its own name as creator when it saves; the author's name must be gone.
    assert wb.properties.creator in (None, "", "openpyxl") and not wb.properties.lastModifiedBy
    assert _zip_leaks(out.content, MUST_GO) == {}


def test_csv_formula_injection_is_neutralised_and_structure_kept() -> None:
    content = MAKERS["csv"]()
    plan, _, _ = _plan_all("csv", content)
    out = redact.redact("csv", content, plan, LIMITS)
    rows = list(csv.reader(io.StringIO(out.content.decode("utf-8"))))
    assert rows[0] == ["name", "email", "phone", "date of birth", "notes"]
    assert len(rows) == 4 and all(len(r) == 5 for r in rows)
    assert rows[2][4].startswith("'=")
    plan.options["neutralize_formulas"] = False
    raw = redact.redact("csv", content, plan, LIMITS).content.decode()
    assert list(csv.reader(io.StringIO(raw)))[2][4] == '=HYPERLINK("http://x")'


def test_every_occurrence_of_a_confirmed_value_is_removed_even_without_a_span() -> None:
    text = f"First {PII['email']}.\nLater, again: {PII['email'].upper()} and {PII['email']}\n"
    plan = RedactionPlan(spans=[], values=[(PII["email"], "[EMAIL]")], options={})
    out = redact.redact("txt", text.encode(), plan, LIMITS)
    assert out.occurrences == 3
    assert PII["email"].lower() not in out.content.decode().lower()


@pytest.mark.parametrize("style", ["label", "redacted", "mask"])
def test_replacement_styles(style: str) -> None:
    from app.detection.categories import replacement_for

    text = f"Email {PII['email']} now".encode()
    replacement = replacement_for("EMAIL_ADDRESS", style)
    plan = RedactionPlan(spans=[], values=[(PII["email"], replacement)], options={"style": style})
    out = redact.redact("txt", text, plan, LIMITS).content.decode()
    assert out == f"Email {replacement} now"


def test_verifier_fails_when_a_value_survives() -> None:
    content = MAKERS["docx"]()
    report = verify.verify("docx", content, [PII["email"], PII["iban"]], LIMITS)
    assert not report.passed and report.leaks > 0
    assert report.leak_locations
    # Reports never contain the value itself.
    assert PII["email"] not in repr(report.leak_locations) and PII["email"] not in repr(report.checks)


def test_pdf_verifier_detects_text_left_in_metadata_only() -> None:
    import pymupdf

    doc = pymupdf.open()
    doc.new_page().insert_text((72, 72), "Nothing here.")
    doc.set_metadata({"author": PII["person"]})
    content = doc.tobytes()
    report = verify.verify("pdf", content, [PII["person"]], LIMITS)
    assert not report.passed


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("a.exe", b"MZ\x90\x00", "unsupported"),
        ("a.pdf", b"not a pdf at all", "PDF"),
        ("a.txt", b"text\x00with nul", ""),
        ("a.docx", b"PK\x03\x04garbage", ""),
        ("a.docm", b"PK\x03\x04", "unsupported"),
    ],
)
def test_upload_validation_rejects_bad_files(name: str, content: bytes, message: str) -> None:
    with pytest.raises(ValidationError) as exc:
        validate_upload(name, content)
    assert message.lower() in str(exc.value).lower()


def _zip_with(entries: dict[str, bytes], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compress) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_zip_bomb_macro_and_path_traversal_are_rejected() -> None:
    base = {"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"}
    bomb = _zip_with({**base, "word/media/big.bin": b"\0" * (30 * 1024 * 1024)})
    with pytest.raises(ValidationError, match=r"(?i)compress|large|expand"):
        validate_upload("bomb.docx", bomb)
    with pytest.raises(ValidationError, match=r"(?i)macro"):
        validate_upload("macro.docx", _zip_with({**base, "word/vbaProject.bin": b"x"}))
    with pytest.raises(ValidationError, match=r"(?i)path|name"):
        validate_upload("trav.docx", _zip_with({**base, "../../evil.xml": b"x"}))


def test_xml_external_entities_are_refused() -> None:
    xxe = (
        b'<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r>'
        b"<w:t>&x;</w:t></w:r></w:p></w:body></w:document>"
    )
    content = MAKERS["docx"]()
    with zipfile.ZipFile(io.BytesIO(content)) as src:
        entries = {n: src.read(n) for n in src.namelist()}
    entries["word/document.xml"] = xxe
    with pytest.raises(ValidationError):
        extract.extract("docx", _zip_with(entries), LIMITS)
