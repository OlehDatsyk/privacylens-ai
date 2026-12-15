"""Synthetic test documents. Every name, number, key and address here is FAKE.

* Card numbers are the well-known test numbers (4111 1111 1111 1111) that pass the Luhn check.
* The IBAN is the published example IBAN (GB82 WEST 1234 5698 7654 32).
* Phone numbers use the UK drama/fiction range (07700 900xxx, 020 7946 0xxx) reserved by Ofcom.
* Emails use example.com / example.org (reserved by RFC 2606).
* Keys and tokens are random-looking strings made up for these tests; none is a real credential.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any

# The values every format embeds. Tests assert each of them is found, then absent from the export.
PII = {
    "person": "Eleanor Whitfield",
    "email": "eleanor.whitfield@example.com",
    "phone": "+44 7700 900123",
    "card": "4111 1111 1111 1111",
    "iban": "GB82 WEST 1234 5698 7654 32",
    "api_key": "sk-proj-Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm",
    "aws_key": "AKIAZ7Q3WEXAMPLE9XYZ",
    "password": "Hx7!pQ2#vL9w",
    "nino": "JG 10 37 58 B",
    "dob": "14/03/1987",
    "address": "42 Lindenfield Road",
}

# Text that must NOT be reported (false-positive controls).
HARMLESS = [
    "Version 2.4.1 was released on schedule.",
    "The order contains 12 items and costs 49.99 in total.",
    "Build 20240611 passed all 318 checks.",
    "The meeting room holds 24 people.",
    "Reference ABCD-1234 is used internally.",
]


def body_text() -> str:
    p = PII
    return (
        f"Customer record for {p['person']}.\n"
        f"Email: {p['email']}\n"
        f"Phone: {p['phone']}\n"
        f"Date of birth: {p['dob']}\n"
        f"National Insurance number: {p['nino']}\n"
        f"Address: {p['address']}, Manchester\n"
        f"Card number {p['card']} and IBAN {p['iban']}.\n"
        f"OPENAI_API_KEY={p['api_key']}\n"
        f"aws_access_key_id = {p['aws_key']}\n"
        f"password: {p['password']}\n" + "\n".join(HARMLESS) + "\n"
    )


def make_txt() -> bytes:
    return body_text().encode("utf-8")


def make_csv() -> bytes:
    p = PII
    rows = [
        ["name", "email", "phone", "date of birth", "notes"],
        [p["person"], p["email"], p["phone"], p["dob"], f"card {p['card']}"],
        [
            "Marcus Oyelaran",
            "marcus.o@example.org",
            "+44 7700 900456",
            "02/11/1990",
            '=HYPERLINK("http://x")',
        ],
        ["Widget", "n/a", "12", "", "Version 2.4.1"],
    ]
    import csv

    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    return buf.getvalue().encode("utf-8")


def make_xlsx(hidden: bool = True) -> bytes:
    import openpyxl
    from openpyxl.comments import Comment

    p = PII
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Customers"
    ws.append(["Name", "Email", "Phone", "Date of birth"])
    ws.append([p["person"], p["email"], p["phone"], p["dob"]])
    ws.append(["Widget", "n/a", 12, None])
    ws["F2"] = '=CONCATENATE("contact ", "' + p["email"] + '")'
    ws["B2"].comment = Comment(f"Verified with {p['person']}", "Reviewer Bob Hartley")
    ws["A5"] = "Link"
    ws["A5"].hyperlink = f"mailto:{p['email']}"
    ws.oddFooter.center.text = f"Prepared for {p['person']}"
    ws.row_dimensions[3].hidden = True
    if hidden:
        secret = wb.create_sheet("Internal")
        secret.sheet_state = "hidden"
        secret.append(["key", "value"])
        secret.append(["openai", p["api_key"]])
        secret.append(["iban", p["iban"]])
    wb.properties.creator = p["person"]
    wb.properties.lastModifiedBy = p["person"]
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def make_docx() -> bytes:
    import docx

    p = PII
    d = docx.Document()
    d.core_properties.author = p["person"]
    d.core_properties.last_modified_by = p["person"]
    d.core_properties.title = f"Record of {p['person']}"
    d.core_properties.comments = f"Contact {p['email']}"
    section = d.sections[0]
    section.header.paragraphs[0].text = f"Confidential - {p['person']}"
    section.footer.paragraphs[0].text = f"Phone {p['phone']}"
    d.add_heading("Customer record", level=1)
    para = d.add_paragraph("Customer: ")
    # The name is split across runs on purpose: redaction must work across run boundaries.
    first, last = p["person"].split(" ")
    para.add_run(first + " ").bold = True
    para.add_run(last)
    d.add_paragraph(f"Email: {p['email']}")
    d.add_paragraph(f"Date of birth: {p['dob']}")
    d.add_paragraph(f"OPENAI_API_KEY={p['api_key']}")
    hidden = d.add_paragraph().add_run(f"password: {p['password']}")
    hidden.font.hidden = True  # hidden text (w:vanish) must be found and removed too
    table = d.add_table(rows=2, cols=2)
    table.cell(0, 0).text = "IBAN"
    table.cell(0, 1).text = p["iban"]
    table.cell(1, 0).text = "Card"
    table.cell(1, 1).text = p["card"]
    for line in HARMLESS:
        d.add_paragraph(line)
    if hasattr(d, "add_comment"):
        with contextlib.suppress(Exception):  # older python-docx
            d.add_comment(
                d.paragraphs[-1].runs, text=f"Ask {p['email']}", author="Bob Hartley", initials="BH"
            )
    buf = io.BytesIO()
    d.save(buf)
    return _add_hyperlink_rel(buf.getvalue(), f"mailto:{p['email']}")


def _add_hyperlink_rel(content: bytes, target: str) -> bytes:
    """Add an external hyperlink relationship (mailto:) to the main document part."""
    import zipfile

    src = zipfile.ZipFile(io.BytesIO(content))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "word/_rels/document.xml.rels":
                data = data.replace(
                    b"</Relationships>",
                    b'<Relationship Id="rIdMail1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                    b'relationships/hyperlink" Target="'
                    + target.encode()
                    + b'" TargetMode="External"/></Relationships>',
                )
            dst.writestr(item, data)
    return out.getvalue()


def make_pdf(scanned_page: bool = False) -> bytes:
    import pymupdf

    p = PII
    doc = pymupdf.open()
    page = doc.new_page()
    y = 72
    for line in body_text().splitlines():
        page.insert_text((72, y), line, fontsize=10)
        y += 16
    # Invisible text (render mode 3), like an OCR layer: must be detected and removed.
    page.insert_text((72, y + 20), f"hidden {p['email']}", fontsize=10, render_mode=3)
    page2 = doc.new_page()
    page2.insert_text((72, 72), f"Second page mentions {p['person']} again.", fontsize=11)
    page2.insert_text((72, 96), "Nothing else of interest here.", fontsize=11)
    annot = page2.add_text_annot((300, 300), f"Reviewer note: call {p['phone']}")
    annot.set_info(title="Bob Hartley")
    annot.update()
    if scanned_page:
        page3 = doc.new_page()
        pix = pymupdf.Pixmap(pymupdf.csRGB, pymupdf.IRect(0, 0, 50, 50), False)
        pix.clear_with(200)
        page3.insert_image(pymupdf.Rect(72, 72, 272, 272), pixmap=pix)
    doc.set_metadata({"author": p["person"], "title": f"Record {p['email']}", "subject": "customer",
                      "keywords": p["phone"], "creator": "test", "producer": "test"})  # fmt: skip
    doc.embfile_add("notes.txt", f"attached {p['iban']}".encode())
    out = doc.tobytes()
    doc.close()
    return out


MAKERS: dict[str, Any] = {
    "txt": make_txt,
    "csv": make_csv,
    "xlsx": make_xlsx,
    "docx": make_docx,
    "pdf": make_pdf,
}
FILENAMES = {
    "txt": "record.txt",
    "csv": "customers.csv",
    "xlsx": "customers.xlsx",
    "docx": "record.docx",
    "pdf": "record.pdf",
}
