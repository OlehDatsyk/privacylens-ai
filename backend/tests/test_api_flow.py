"""End-to-end API workflow: upload -> scan -> review findings -> export -> download -> verify."""

from __future__ import annotations

import hashlib
import io
import zipfile
from datetime import datetime, timedelta
from typing import Any

import pytest

from tests.conftest import Account
from tests.fixtures import FILENAMES, MAKERS, PII


def _scanned(account: Account, fmt: str) -> dict[str, Any]:
    doc = account.upload_fixture(fmt)
    detail = account.get(f"/documents/{doc['id']}").json()
    assert detail["status"] == "scanned", detail
    assert detail["latest_scan"]["status"] == "completed"
    return dict(detail)


@pytest.mark.parametrize("fmt", ["txt", "csv", "xlsx", "docx", "pdf"])
def test_full_workflow_per_format(account: Account, fmt: str) -> None:
    doc = _scanned(account, fmt)
    assert doc["filename"] == FILENAMES[fmt] and doc["format"] == fmt
    findings = account.findings(doc["id"])
    assert findings and all(f["status"] == "pending" for f in findings)
    # Lists never carry values, only masked previews.
    listing = account.get(f"/documents/{doc['id']}/findings").text
    for key in ("email", "card", "iban", "api_key"):
        assert PII[key] not in listing

    # Nothing is redacted before confirmation: exporting with pending findings is refused.
    r = account.post(f"/documents/{doc['id']}/exports", json={})
    assert r.status_code == 409 and "pending" in r.json()["detail"]

    assert account.confirm_all(doc["id"]) == len(findings)
    export = account.export(doc["id"])
    assert export["status"] == "completed", export
    assert export["verification"]["passed"] is True
    assert export["findings_redacted"] == len(findings)
    names = [c["name"] for c in export["verification"]["checks"]]
    assert "Original document unchanged" in names

    content = account.download(export["id"])
    assert content and content != MAKERS[fmt]()
    for key in ("email", "card", "iban", "api_key"):
        assert PII[key].encode() not in content
    if fmt in ("docx", "xlsx"):
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            joined = b"".join(zf.read(n) for n in zf.namelist())
        for key in ("email", "card", "iban", "api_key", "person"):
            assert PII[key].encode() not in joined, key

    # The original is still available, unchanged (members can download it; it is audited).
    original = account.get(f"/documents/{doc['id']}/original")
    assert original.status_code == 200
    assert hashlib.sha256(original.content).hexdigest() == doc["sha256"]
    history = account.get("/exports").json()
    assert history["total"] == 1 and history["items"][0]["document_filename"] == FILENAMES[fmt]


def test_rejected_and_ignored_findings_are_kept(account: Account) -> None:
    doc = _scanned(account, "txt")
    findings = account.findings(doc["id"])
    values = account.reveal(doc["id"], [f["id"] for f in findings])
    email = next(f for f in findings if values[f["id"]] == PII["email"])
    card = next(f for f in findings if f["entity_type"] == "CREDIT_CARD")
    assert (
        account.patch(
            f"/documents/{doc['id']}/findings/{email['id']}", json={"status": "rejected"}
        ).status_code
        == 200
    )
    assert (
        account.patch(f"/documents/{doc['id']}/findings/{card['id']}", json={"status": "ignored"}).status_code
        == 200
    )
    account.confirm_all(doc["id"])
    export = account.export(doc["id"])
    text = account.download(export["id"]).decode()
    assert PII["email"] in text and PII["card"] in text
    assert PII["iban"] not in text and PII["api_key"] not in text


def test_reveal_returns_values_and_is_audited(account: Account) -> None:
    doc = _scanned(account, "txt")
    ids = [f["id"] for f in account.findings(doc["id"])][:3]
    r = account.post(f"/documents/{doc['id']}/findings/reveal", json={"ids": ids})
    assert r.status_code == 200
    assert all("value" in f and "context" in f for f in r.json())
    audit = account.get("/audit").json()
    events = audit["items"] if isinstance(audit, dict) else audit
    assert any(e["action"] == "findings.revealed" for e in events)
    # Audit entries never contain the revealed values.
    assert PII["email"] not in account.get("/audit").text


def test_edit_finding_text_and_replacement(account: Account) -> None:
    doc = _scanned(account, "txt")
    findings = account.findings(doc["id"])
    values = account.reveal(doc["id"], [f["id"] for f in findings])
    person = next(f for f in findings if values[f["id"]] == PII["person"])
    url = f"/documents/{doc['id']}/findings/{person['id']}"
    bad = account.patch(url, json={"replacement": f"Ms {PII['person']}"})
    assert bad.status_code == 422
    ok = account.patch(url, json={"replacement": "[CLIENT]", "entity_type": "PERSON", "status": "confirmed"})
    assert ok.status_code == 200 and ok.json()["replacement"] == "[CLIENT]"
    account.post(f"/documents/{doc['id']}/findings/bulk", json={"action": "reject", "status": "pending"})
    export = account.export(doc["id"])
    text = account.download(export["id"]).decode()
    assert "[CLIENT]" in text and PII["person"] not in text
    # Edit the detected text itself (e.g. widen it): the edited value is redacted everywhere.
    r = account.patch(url, json={"text": "Eleanor"})
    assert r.status_code == 200 and r.json()["edited"] is True


def test_manual_finding_must_occur_and_is_redacted_everywhere(account: Account) -> None:
    doc = _scanned(account, "txt")
    missing = account.post(f"/documents/{doc['id']}/findings", json={"text": "Not in this document"})
    assert missing.status_code == 422
    r = account.post(f"/documents/{doc['id']}/findings", json={"text": "Manchester", "entity_type": "CITY"})
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "confirmed" and r.json()["method"] == "manual"
    account.post(f"/documents/{doc['id']}/findings/bulk", json={"action": "reject", "status": "pending"})
    text = account.download(account.export(doc["id"])["id"]).decode()
    assert "Manchester" not in text and "[CITY]" in text


def test_bulk_actions_by_filter_ids_and_same_value(account: Account) -> None:
    doc = _scanned(account, "csv")
    findings = account.findings(doc["id"])
    secrets = account.post(
        f"/documents/{doc['id']}/findings/bulk", json={"action": "confirm", "category": "financial"}
    )
    assert secrets.status_code == 200 and secrets.json()["updated"] >= 1
    first = findings[0]
    same = account.post(
        f"/documents/{doc['id']}/findings/bulk", json={"action": "ignore", "same_value_as": first["id"]}
    )
    assert same.json()["updated"] >= 1
    ids = [f["id"] for f in findings[:2]]
    assert (
        account.post(f"/documents/{doc['id']}/findings/bulk", json={"action": "reset", "ids": ids}).json()[
            "updated"
        ]
        == 2
    )
    assert (
        account.post(f"/documents/{doc['id']}/findings/bulk", json={"action": "confirm"}).status_code == 422
    )


def test_rescan_carries_over_decisions(account: Account) -> None:
    doc = _scanned(account, "txt")
    findings = account.findings(doc["id"])
    account.post(
        f"/documents/{doc['id']}/findings/bulk", json={"action": "reject", "ids": [findings[0]["id"]]}
    )
    r = account.post(f"/documents/{doc['id']}/scans")
    assert r.status_code == 202
    new = account.findings(doc["id"])
    assert new[0]["scan_id"] != findings[0]["scan_id"]
    assert sum(1 for f in new if f["status"] == "rejected") >= 1
    scans = account.get(f"/documents/{doc['id']}/scans").json()
    assert len(scans) == 2 and scans[0]["stats"]["carried_over_decisions"] >= 1


def test_allow_pending_export_keeps_pending_values_and_warns(account: Account) -> None:
    doc = _scanned(account, "txt")
    export = account.export(doc["id"], allow_pending=True)
    assert export["status"] == "completed"
    assert any("pending" in w for w in export["warnings"])
    assert PII["email"] in account.download(export["id"]).decode()


def test_preview_content_and_pdf_page_images(account: Account) -> None:
    doc = _scanned(account, "pdf")
    content = account.get(f"/documents/{doc['id']}/content").json()
    assert content["total_segments"] >= 2
    assert any(seg["findings"] for seg in content["segments"])
    page = account.get(f"/documents/{doc['id']}/pages/0?zoom=1")
    assert page.status_code == 200 and page.content[:8] == b"\x89PNG\r\n\x1a\n"
    assert float(page.headers["X-Page-Width"]) > 0
    assert account.get(f"/documents/{doc['id']}/pages/99").status_code == 404
    account.confirm_all(doc["id"])
    export = account.export(doc["id"])
    redacted = account.get(f"/exports/{export['id']}/content").json()
    assert PII["email"] not in str(redacted)
    assert account.get(f"/exports/{export['id']}/pages/0").status_code == 200


def test_library_search_filters_and_counts(account: Account) -> None:
    _scanned(account, "txt")
    _scanned(account, "csv")
    lib = account.get("/documents").json()
    assert lib["total"] == 2
    assert all(d["finding_counts"]["total"] > 0 for d in lib["items"])
    assert account.get("/documents?format=csv").json()["total"] == 1
    assert account.get("/documents?q=customers").json()["total"] == 1


def test_delete_document_removes_exports_and_findings(account: Account) -> None:
    doc = _scanned(account, "txt")
    account.confirm_all(doc["id"])
    export = account.export(doc["id"])
    assert account.delete(f"/documents/{doc['id']}").status_code == 204
    assert account.get(f"/documents/{doc['id']}").status_code == 404
    assert account.get(f"/exports/{export['id']}").status_code == 404


def test_delete_export(account: Account) -> None:
    doc = _scanned(account, "txt")
    account.confirm_all(doc["id"])
    export = account.export(doc["id"])
    assert account.delete(f"/exports/{export['id']}").status_code == 204
    assert account.get(f"/exports/{export['id']}/download").status_code == 404


def test_meta_describes_formats_limitations_and_privacy(client: Any) -> None:
    meta = client.get("/api/meta").json()
    assert {f["format"] for f in meta["formats"]} >= {"pdf", "docx", "xlsx", "csv", "txt"}
    assert all(f["limitations"] for f in meta["formats"])
    assert meta["general_limitations"] and meta["privacy"]
    assert meta["ai"]["content_allowed"] is False
    text = str(meta).lower()
    assert "guarantee" not in text or "not guarantee" in text or "no guarantee" in text


def test_health(client: Any) -> None:
    assert client.get("/api/health").json()["status"] == "ok"
    ready = client.get("/api/health/ready").json()
    assert ready["checks"]["database"] == "ok" and ready["checks"]["migration"] == "0001"


def test_export_retention_change_applies_to_existing_exports(account: Account) -> None:
    doc = _scanned(account, "txt")
    account.confirm_all(doc["id"])
    export = account.export(doc["id"])
    assert account.get(f"/exports/{export['id']}").json()["status"] == "completed"
    r = account.patch("", json={"export_retention_days": 1})
    assert r.status_code == 200, r.text
    updated = account.get(f"/exports/{export['id']}").json()
    expires = datetime.fromisoformat(updated["expires_at"])
    created = datetime.fromisoformat(updated["created_at"])
    assert abs((expires - created) - timedelta(days=1)) < timedelta(minutes=1)
    # An export never outlives its document.
    account.patch("", json={"retention_days": 1, "export_retention_days": 1})
    document = account.get(f"/documents/{doc['id']}").json()
    updated = account.get(f"/exports/{export['id']}").json()
    assert datetime.fromisoformat(updated["expires_at"]) <= datetime.fromisoformat(document["expires_at"])
