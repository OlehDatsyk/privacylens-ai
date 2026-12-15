"""Helpers for Office Open XML packages (DOCX / XLSX): safe XML parsing and paragraph text mapping."""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass
from typing import Any

from lxml import etree

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
XML_NS = "http://www.w3.org/XML/1998/namespace"
_T = f"{{{W}}}t"
_DEL = f"{{{W}}}delText"
_INSTR = f"{{{W}}}instrText"
_DELINSTR = f"{{{W}}}delInstrText"
_TAB = f"{{{W}}}tab"
_BR = f"{{{W}}}br"
_CR = f"{{{W}}}cr"
_P = f"{{{W}}}p"
_TC = f"{{{W}}}tc"
_TEXT_TAGS = {_T, _DEL, _INSTR, _DELINSTR}
_VIRTUAL = {_TAB: "\t", _BR: "\n", _CR: "\n"}

# Parts that hold styling / configuration, not content. They are excluded from the raw value sweep (to avoid
# rewriting style names) but are still checked during verification.
NON_CONTENT_PARTS = re.compile(
    r"^(\[Content_Types\]\.xml|word/(styles|stylesWithEffects|settings|fontTable|webSettings|numbering)\.xml|"
    r"(word|xl)/theme/.*|xl/styles\.xml|docProps/app\.xml)$"
)


def safe_parser() -> etree.XMLParser:
    """No entity expansion, no DTD loading, no network access, no huge trees (XXE / billion laughs)."""
    return etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
        remove_blank_text=False,
    )


def parse_xml(data: bytes) -> etree._Element:
    if b"<!DOCTYPE" in data[:2048] or b"<!ENTITY" in data[:65536]:
        raise ValueError("DTDs are not allowed in document XML")
    return etree.fromstring(data, parser=safe_parser())


def read_package(content: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        return {
            info.filename: archive.read(info.filename) for info in archive.infolist() if not info.is_dir()
        }


def write_package(parts: dict[str, bytes], order: list[str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        names = [n for n in order if n in parts] + [n for n in parts if n not in order]
        for name in names:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))  # no timestamps
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, parts[name])
    return out.getvalue()


@dataclass
class ParagraphMap:
    element: Any
    text: str
    # (node, start, end) for editable text nodes; virtual characters (tabs, breaks) have node None
    nodes: list[tuple[Any, int, int]]
    in_table: bool


def _owner_paragraph(node: Any) -> Any:
    parent = node.getparent()
    while parent is not None and parent.tag != _P:
        parent = parent.getparent()
    return parent


def paragraphs(root: etree._Element) -> list[ParagraphMap]:
    """Every w:p in document order with its text assembled from w:t / w:delText / w:instrText across runs.

    Text inside nested paragraphs (text boxes) belongs to the nested paragraph only.
    """
    result: list[ParagraphMap] = []
    for p in root.iter(_P):
        pieces: list[str] = []
        nodes: list[tuple[Any, int, int]] = []
        pos = 0
        for node in p.iter():
            tag = node.tag
            if tag in _TEXT_TAGS or tag in _VIRTUAL:
                if _owner_paragraph(node) is not p:
                    continue
                value = _VIRTUAL.get(tag) if tag in _VIRTUAL else (node.text or "")
                assert value is not None
                nodes.append((node if tag in _TEXT_TAGS else None, pos, pos + len(value)))
                pieces.append(value)
                pos += len(value)
        in_table = any(a.tag == _TC for a in p.iterancestors())
        result.append(ParagraphMap(element=p, text="".join(pieces), nodes=nodes, in_table=in_table))
    return result


def replace_in_paragraph(pm: ParagraphMap, spans: list[tuple[int, int, str]]) -> int:
    """Apply non-overlapping (start, end, replacement) spans to the paragraph's text nodes. Returns spans applied."""
    applied = 0
    for start, end, replacement in sorted(spans, key=lambda s: s[0], reverse=True):
        first = True
        touched = False
        for node, ns, ne in pm.nodes:
            if node is None or ne <= start or ns >= end:
                continue
            text = node.text or ""
            local_start = max(start, ns) - ns
            local_end = min(end, ne) - ns
            insert = replacement if first else ""
            node.text = text[:local_start] + insert + text[local_end:]
            if node.tag in (_T, _DEL, _INSTR, _DELINSTR):
                node.set(f"{{{XML_NS}}}space", "preserve")
            first = False
            touched = True
        if touched:
            applied += 1
    return applied


def all_text_nodes(root: etree._Element) -> list[str]:
    return [n.text or "" for n in root.iter() if n.tag in _TEXT_TAGS]
