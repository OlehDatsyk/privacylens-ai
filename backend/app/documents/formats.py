"""Supported formats, upload validation and format limitations.

Documents are untrusted input. Validation here is cheap and runs before anything is stored:

* the extension must be on the allow-list AND the content must match it (magic bytes / structure);
* ZIP-based formats (DOCX, XLSX) are checked for decompression bombs, path tricks and macros before parsing;
* macro-enabled and password-protected files are rejected;
* text formats must decode as text and contain no NUL bytes.

Deep parsing (PDF pages, DOCX XML, spreadsheet cells) happens later in the isolated parser process.
"""

from __future__ import annotations

import io
import re
import unicodedata
import zipfile
from dataclasses import dataclass, field
from typing import Any

from app.config import get_settings

FORMATS: dict[str, dict[str, Any]] = {
    "pdf": {
        "label": "PDF",
        "extensions": [".pdf"],
        "content_type": "application/pdf",
        "redaction": "True redaction: text, vector graphics and image pixels under each box are removed from the "
        "page content (PyMuPDF apply_redactions), then metadata, XMP, annotations, links, form fields, embedded "
        "files, JavaScript and hidden text are scrubbed and the file is rewritten without old objects.",
        "limitations": [
            "Scanned pages (images without a text layer) are not OCR'd: text inside images is not detected.",
            "Images that do not overlap a confirmed redaction are kept unchanged and may contain personal data.",
            "Hidden text layers (for example OCR layers) are removed from the export.",
            "Password-protected PDFs are rejected.",
            "Text drawn as vector outlines (not real text) cannot be detected.",
        ],
    },
    "docx": {
        "label": "Word (DOCX)",
        "extensions": [".docx"],
        "content_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "redaction": "Text is replaced in the document body, tables, headers, footers, footnotes, endnotes, "
        "comments, tracked insertions and deletions and field codes; hyperlink targets and every other XML part are "
        "swept for the redacted values; document properties are cleared and custom properties removed.",
        "limitations": [
            "Images, embedded objects (OLE) and charts are not inspected; they are listed as warnings.",
            "Formatting of a run that contained a redacted value is kept for the replacement text.",
            "Macro-enabled documents (.docm) and password-protected documents are rejected.",
        ],
    },
    "xlsx": {
        "label": "Excel (XLSX)",
        "extensions": [".xlsx"],
        "content_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "redaction": "Cell values, formulas, comments, hyperlinks, headers/footers, defined names and sheet titles "
        "are cleaned on every sheet, including hidden and very hidden sheets, rows and columns. Cached formula "
        "results are not written to the export, and every XML part is swept for the redacted values.",
        "limitations": [
            "Charts, images and pivot table layouts are not preserved by the spreadsheet writer (openpyxl).",
            "Numbers detected as sensitive (for example phone numbers stored as numbers) become text.",
            "Macro-enabled workbooks (.xlsm) and password-protected workbooks are rejected.",
        ],
    },
    "csv": {
        "label": "CSV",
        "extensions": [".csv"],
        "content_type": "text/csv",
        "redaction": "Each cell is cleaned; the delimiter is kept. Cells that would start a spreadsheet formula "
        "(=, +, -, @) can be neutralised to prevent CSV injection.",
        "limitations": [
            "The output is always UTF-8.",
            "Quoting may be normalised (minimal quoting).",
        ],
    },
    "txt": {
        "label": "Plain text",
        "extensions": [".txt", ".text", ".log", ".md"],
        "content_type": "text/plain",
        "redaction": "Values are replaced in the text; everything else is kept byte for byte (re-encoded as UTF-8).",
        "limitations": ["The output is always UTF-8."],
    },
}

GENERAL_LIMITATIONS = [
    "Detection is automated and imperfect: it can miss sensitive data (false negatives) and flag harmless text "
    "(false positives). Review every finding and the exported file before sharing it.",
    "Person names and free-form addresses use an English language model; other languages get pattern-based "
    "detection only (emails, phone numbers, IBANs, card numbers, keys and similar).",
    "Text in images is not read (no OCR).",
]


class ValidationError(Exception):
    """The upload is not acceptable. The message is safe to show to the user."""


@dataclass
class Validated:
    format: str
    content_type: str
    properties: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_filename(name: str) -> str:
    """Display name only: strip directories, control characters and odd Unicode; never used as a path."""
    name = unicodedata.normalize("NFC", name or "")
    name = name.replace("\\", "/").split("/")[-1]
    name = _CONTROL.sub("", name).strip().strip(".")
    name = re.sub(r"[<>:\"|?*]", "_", name)
    if not name:
        name = "document"
    if len(name) > 200:
        stem, dot, ext = name.rpartition(".")
        name = (stem[: 190 - len(ext)] + dot + ext) if dot and len(ext) <= 8 else name[:200]
    return name


def format_for_filename(filename: str) -> str | None:
    lower = filename.lower()
    for fmt, info in FORMATS.items():
        if any(lower.endswith(ext) for ext in info["extensions"]):
            return fmt
    return None


def _check_zip(content: bytes, kind: str) -> dict[str, Any]:
    s = get_settings()
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile as exc:
        raise ValidationError(
            f"The file is not a valid {kind.upper()} document (damaged ZIP container)."
        ) from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > s.max_zip_entries:
            raise ValidationError("The document contains too many parts to be processed safely.")
        total = 0
        names = set()
        for info in infos:
            name = info.filename
            if name.startswith("/") or ".." in name.split("/") or "\\" in name:
                raise ValidationError("The document contains an invalid internal path.")
            if info.flag_bits & 0x1:
                raise ValidationError("Password-protected (encrypted) documents are not supported.")
            total += info.file_size
            if (
                info.compress_size
                and info.file_size / max(info.compress_size, 1) > s.max_zip_ratio
                and info.file_size > 1024 * 1024
            ):
                raise ValidationError(
                    "The document is compressed suspiciously (possible decompression bomb)."
                )
            names.add(name)
        if total > s.max_zip_uncompressed_bytes:
            raise ValidationError("The document expands to more data than this server accepts.")
        if "[Content_Types].xml" not in names:
            if "EncryptionInfo" in names or "EncryptedPackage" in names:
                raise ValidationError("Password-protected documents are not supported.")
            raise ValidationError(f"The file is not a valid {kind.upper()} document.")
        content_types = archive.read("[Content_Types].xml")[:200_000].decode("utf-8", "replace")
    props: dict[str, Any] = {"parts": len(names)}
    lowered = {n.lower() for n in names}
    if any(n.endswith("vbaproject.bin") for n in lowered) or "macroenabled" in content_types.lower():
        raise ValidationError(
            "Macro-enabled documents are not accepted. Save the file without macros (.docx/.xlsx)."
        )
    if kind == "docx":
        if "word/document.xml" not in names:
            raise ValidationError("The file is not a valid Word (DOCX) document.")
        props["images"] = sum(1 for n in lowered if n.startswith("word/media/"))
        props["embedded_objects"] = sum(1 for n in lowered if n.startswith("word/embeddings/"))
        props["charts"] = sum(1 for n in lowered if n.startswith("word/charts/") and n.endswith(".xml"))
        props["comments"] = "word/comments.xml" in names
        props["custom_properties"] = "docProps/custom.xml" in names
    else:
        if "xl/workbook.xml" not in names:
            raise ValidationError("The file is not a valid Excel (XLSX) workbook.")
        props["images"] = sum(1 for n in lowered if n.startswith("xl/media/"))
        props["charts"] = sum(1 for n in lowered if n.startswith("xl/charts/") and n.endswith(".xml"))
        props["pivot_caches"] = sum(1 for n in lowered if n.startswith("xl/pivotcache/") and "records" in n)
        props["external_links"] = sum(
            1 for n in lowered if n.startswith("xl/externallinks/") and n.endswith(".xml")
        )
        props["embedded_objects"] = sum(1 for n in lowered if n.startswith("xl/embeddings/"))
    return props


def decode_text(content: bytes) -> tuple[str, str]:
    """Decode text bytes; returns (text, encoding). Raises ValidationError for binary content."""
    if b"\x00" in content[:65536] and not content.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValidationError("The file looks binary, not text.")
    for bom, enc in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if content.startswith(bom):
            return content.decode(enc), enc
    try:
        return content.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    from charset_normalizer import from_bytes

    best = from_bytes(content[:2_000_000]).best()
    if best is None or best.encoding is None:
        raise ValidationError("The text encoding could not be recognised.")
    try:
        return content.decode(best.encoding), best.encoding
    except (UnicodeDecodeError, LookupError) as exc:
        raise ValidationError("The text encoding could not be recognised.") from exc


def validate_upload(filename: str, content: bytes) -> Validated:
    s = get_settings()
    if not content:
        raise ValidationError("The file is empty.")
    if len(content) > s.max_upload_bytes:
        raise ValidationError(f"The file is larger than the {s.max_upload_bytes // (1024 * 1024)} MB limit.")
    fmt = format_for_filename(filename)
    if fmt is None:
        raise ValidationError("Unsupported file type. Supported: PDF, DOCX, XLSX, CSV and TXT.")
    info = FORMATS[fmt]
    result = Validated(format=fmt, content_type=info["content_type"])
    if fmt == "pdf":
        if not content[:1024].lstrip().startswith(b"%PDF-"):
            raise ValidationError("The file does not look like a PDF (missing %PDF header).")
        head = content[:4_000_000]
        if b"/Encrypt" in head:
            result.properties["maybe_encrypted"] = True
        if b"/JavaScript" in content or b"/JS " in content or b"/JS(" in content:
            result.properties["javascript"] = True
            result.warnings.append("The PDF contains JavaScript. It is removed from redacted exports.")
        if b"/EmbeddedFile" in content:
            result.properties["embedded_files"] = True
            result.warnings.append(
                "The PDF has embedded file attachments. They are not scanned and are removed from redacted exports."
            )
    elif fmt in ("docx", "xlsx"):
        if not content.startswith(b"PK\x03\x04"):
            if content.startswith(b"\xd0\xcf\x11\xe0"):
                raise ValidationError(
                    "This is a legacy or password-protected Office file. Save it as an unprotected .docx/.xlsx first."
                )
            raise ValidationError(f"The file does not look like a {info['label']} document.")
        result.properties.update(_check_zip(content, fmt))
        if result.properties.get("images"):
            result.warnings.append(
                f"{result.properties['images']} embedded image(s) are not inspected (no OCR); check them manually."
            )
        if result.properties.get("embedded_objects"):
            result.warnings.append("Embedded objects (OLE) are not inspected; check them manually.")
        if fmt == "xlsx" and result.properties.get("charts"):
            result.warnings.append(
                "Charts are not kept in the redacted export (spreadsheet writer limitation)."
            )
        if fmt == "xlsx" and result.properties.get("pivot_caches"):
            result.warnings.append(
                "The workbook has pivot table caches; the export sweeps them for redacted values, but review pivots."
            )
    else:
        text, encoding = decode_text(content)
        if len(text) > s.max_text_chars:
            raise ValidationError("The text is longer than this server accepts.")
        result.properties.update(
            {"encoding": encoding, "characters": len(text), "lines": text.count("\n") + 1}
        )
        if (
            fmt == "csv"
            and "\n" not in text.strip()
            and "," not in text
            and ";" not in text
            and "\t" not in text
        ):
            result.warnings.append("No delimiter was found; the file is treated as a single column.")
    return result
