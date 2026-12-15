"""Security and privacy controls: workspace isolation, roles, encryption at rest, secure deletion, retention,
safe logging, upload abuse, the isolated parser process and custom-pattern safety."""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from sqlalchemy import text

from app.db import get_engine
from tests.conftest import Account, add_member, as_member
from tests.fixtures import FILENAMES, MAKERS, PII

SENSITIVE = ("email", "card", "iban", "api_key", "person", "password", "phone")


def _scan(account: Account, fmt: str = "txt") -> dict[str, Any]:
    return account.upload_fixture(fmt)


# --------------------------------------------------------------------------- isolation (IDOR)


def test_other_workspace_cannot_reach_documents_findings_exports(
    make_account: Callable[..., Account],
) -> None:
    alice, mallory = make_account(), make_account()
    doc = _scan(alice)
    alice.confirm_all(doc["id"])
    export = alice.export(doc["id"])
    finding = alice.findings(doc["id"])[0]
    # Mallory uses her own workspace id with Alice's object ids: every route answers 404.
    for path in (
        f"/documents/{doc['id']}",
        f"/documents/{doc['id']}/findings",
        f"/documents/{doc['id']}/content",
        f"/documents/{doc['id']}/original",
        f"/exports/{export['id']}",
        f"/exports/{export['id']}/download",
        f"/scans/{doc['latest_scan_id']}",
    ):
        assert mallory.get(path).status_code == 404, path
    assert (
        mallory.post(f"/documents/{doc['id']}/findings/reveal", json={"ids": [finding["id"]]}).status_code
        == 404
    )
    assert (
        mallory.patch(
            f"/documents/{doc['id']}/findings/{finding['id']}", json={"status": "rejected"}
        ).status_code
        == 404
    )
    assert mallory.delete(f"/documents/{doc['id']}").status_code == 404
    # Mallory using Alice's workspace id directly is refused too.
    intruder = as_member(alice, mallory)
    assert intruder.get(f"/documents/{doc['id']}").status_code == 404
    assert intruder.get("/documents").status_code == 404


def test_finding_ids_from_another_document_are_ignored(account: Account) -> None:
    a, b = _scan(account), _scan(account, "csv")
    other = account.findings(b["id"])[0]["id"]
    r = account.post(f"/documents/{a['id']}/findings/reveal", json={"ids": [other]})
    assert r.status_code == 200 and r.json() == []
    assert (
        account.patch(f"/documents/{a['id']}/findings/{other}", json={"status": "rejected"}).status_code
        == 404
    )


# --------------------------------------------------------------------------- roles


def test_viewer_is_read_only_but_can_download_exports(make_account: Callable[..., Account]) -> None:
    owner, viewer_acct = make_account(), make_account()
    add_member(owner, viewer_acct, "viewer")
    viewer = as_member(owner, viewer_acct)
    doc = _scan(owner)
    owner.confirm_all(doc["id"])
    export = owner.export(doc["id"])
    assert viewer.get("/documents").status_code == 200
    assert viewer.get(f"/documents/{doc['id']}/findings").status_code == 200
    assert viewer.get(f"/exports/{export['id']}/download").status_code == 200
    forbidden = [
        viewer.client.post(
            viewer.url("/documents"), content=b"x", headers={**viewer.headers, "X-Filename": "a.txt"}
        ),
        viewer.post(
            f"/documents/{doc['id']}/findings/reveal", json={"ids": [owner.findings(doc["id"])[0]["id"]]}
        ),
        viewer.post(f"/documents/{doc['id']}/findings/bulk", json={"action": "confirm", "status": "pending"}),
        viewer.post(f"/documents/{doc['id']}/exports", json={}),
        viewer.get(f"/documents/{doc['id']}/original"),
        viewer.get(f"/documents/{doc['id']}/content"),
        viewer.get(f"/documents/{doc['id']}/pages/0"),
        viewer.delete(f"/documents/{doc['id']}"),
        viewer.patch("", json={"ai_mode": "metadata"}),
    ]
    assert [r.status_code for r in forbidden] == [403] * len(forbidden)


def test_member_cannot_change_privacy_settings_or_recognizers(make_account: Callable[..., Account]) -> None:
    owner, member_acct = make_account(), make_account()
    add_member(owner, member_acct, "member")
    member = as_member(owner, member_acct)
    assert member.patch("", json={"retention_days": 1}).status_code == 403
    rec = {"name": "Employee", "entity_type": "EMPLOYEE_ID", "pattern": r"EMP-\d{6}"}
    assert member.post("/recognizers", json=rec).status_code == 403
    assert owner.post("/recognizers", json=rec).status_code == 201


# --------------------------------------------------------------------------- encryption at rest


def test_documents_findings_and_exports_are_encrypted_at_rest(account: Account) -> None:
    doc = _scan(account, "txt")
    account.confirm_all(doc["id"])
    account.export(doc["id"], allow_pending=True)
    with get_engine().connect() as conn:
        blobs = [bytes(r[0] or b"") for r in conn.execute(text("SELECT ciphertext FROM stored_blobs"))]
        findings = [r[0] + r[1] for r in conn.execute(text("SELECT text_enc, context_enc FROM findings"))]
        dump = "\n".join(
            str(r) for r in conn.execute(text("SELECT details::text, action FROM audit_events"))
        ) + "\n".join(
            str(r)
            for r in conn.execute(text("SELECT filename, properties::text, warnings::text FROM documents"))
        )
    assert len(blobs) == 2 and all(blobs)
    for key in SENSITIVE:
        value = PII[key].encode()
        assert not any(value in b for b in blobs), key
        assert not any(PII[key] in f for f in findings), key
        assert PII[key] not in dump, key
    assert all(f.startswith("enc:v1:") for f in findings)


def test_wrong_master_key_cannot_read_documents(account: Account, settings_env: Callable[..., None]) -> None:
    from app import crypto

    doc = _scan(account)
    settings_env(DATA_ENCRYPTION_KEY="a-completely-different-key-0123456789abcdef")
    crypto.clear_caches()
    r = account.get(f"/documents/{doc['id']}/original")
    assert r.status_code == 500
    settings_env(
        DATA_ENCRYPTION_KEY="new-rotated-key-0123456789abcdefghij,test-data-encryption-key-0123456789abcdef"
    )
    crypto.clear_caches()
    assert account.get(f"/documents/{doc['id']}/original").content == MAKERS["txt"]()


# --------------------------------------------------------------------------- deletion and retention


def test_secure_deletion_removes_blobs_and_keys(account: Account) -> None:
    doc = _scan(account)
    account.confirm_all(doc["id"])
    account.export(doc["id"])
    assert account.delete(f"/documents/{doc['id']}").status_code == 204
    with get_engine().connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM stored_blobs")) == 0
        assert conn.scalar(text("SELECT count(*) FROM findings")) == 0
        assert conn.scalar(text("SELECT count(*) FROM exports")) == 0


def test_filesystem_backend_overwrites_and_removes_files(
    make_account: Callable[..., Account], settings_env: Callable[..., None], tmp_path: Path
) -> None:
    settings_env(STORAGE_BACKEND="filesystem", STORAGE_DIR=str(tmp_path))
    account = make_account()
    doc = _scan(account)
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert len(files) == 1
    assert PII["email"].encode() not in files[0].read_bytes()
    assert account.delete(f"/documents/{doc['id']}").status_code == 204
    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


def test_retention_sweep_deletes_expired_documents_and_exports(account: Account) -> None:
    from app.services.retention import sweep

    doc = _scan(account)
    account.confirm_all(doc["id"])
    export = account.export(doc["id"])
    result = sweep(datetime.now(UTC) + timedelta(days=8))
    assert account.get(f"/exports/{export['id']}").json()["status"] == "expired"
    assert account.get(f"/exports/{export['id']}/download").status_code == 410
    result = sweep(datetime.now(UTC) + timedelta(days=31))
    assert result["documents_deleted"] == 1
    assert account.get(f"/documents/{doc['id']}").status_code == 404


def test_shorter_retention_applies_to_existing_documents(account: Account) -> None:
    doc = _scan(account)
    assert account.patch("", json={"retention_days": 1}).status_code == 200
    expires = datetime.fromisoformat(account.get(f"/documents/{doc['id']}").json()["expires_at"])
    assert expires < datetime.now(UTC) + timedelta(days=2)


def test_delete_account_deletes_sole_owned_workspace(account: Account) -> None:
    _scan(account)
    r = account.client.post(
        "/api/auth/delete-account", json={"password": "Correct-Horse-42"}, headers=account.headers
    )
    assert r.status_code == 204
    with get_engine().connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM documents")) == 0
        assert conn.scalar(text("SELECT count(*) FROM stored_blobs")) == 0


# --------------------------------------------------------------------------- logs


def test_logs_never_contain_document_content_or_file_names(
    account: Account, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    secret_name = "Eleanor-Whitfield-medical-record.txt"
    doc = account.upload(MAKERS["txt"](), secret_name)
    findings = account.findings(doc["id"])
    account.reveal(doc["id"], [f["id"] for f in findings])
    account.confirm_all(doc["id"])
    account.download(account.export(doc["id"])["id"])
    account.get(f"/documents/{doc['id']}/content")
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert logged  # something was logged (scan/export completion)
    for key in SENSITIVE:
        assert PII[key] not in logged, key
    assert "Eleanor" not in logged and "medical-record" not in logged


# --------------------------------------------------------------------------- uploads


def test_upload_rejections(account: Account, settings_env: Callable[..., None]) -> None:
    assert account.upload(b"MZ\x90\x00binary", "tool.exe", expect=422)
    # A file with a PDF header passes the cheap checks; the isolated parser then fails it with a safe message.
    fake = account.upload(b"%PDF-1.7 garbage", "fake.pdf")
    assert fake["status"] == "failed" and "could not be opened" in fake["latest_scan"]["error_message"]
    assert account.upload(b"plain text", "notes.pdf", expect=422)
    r = account.client.post(account.url("/documents"), content=b"abc", headers={**account.headers})
    assert r.status_code == 422  # missing X-Filename
    settings_env(MAX_UPLOAD_BYTES="2048")
    big = account.client.post(
        account.url("/documents"), content=b"a" * 5000, headers={**account.headers, "X-Filename": "big.txt"}
    )
    assert big.status_code == 413


def test_filename_is_sanitised(account: Account) -> None:
    doc = account.upload(MAKERS["txt"](), "../../etc/<script>passwd.txt")
    assert "/" not in doc["filename"] and "\\" not in doc["filename"] and "<" not in doc["filename"]
    unicode_name = account.upload(MAKERS["txt"](), "звіт клієнта.txt")
    assert unicode_name["filename"] == "звіт клієнта.txt"
    r = account.get(f"/documents/{unicode_name['id']}/original")
    assert quote("звіт клієнта.txt") in r.headers["content-disposition"]


def test_malware_scanner_fails_closed(account: Account, settings_env: Callable[..., None]) -> None:
    settings_env(MALWARE_SCANNER="clamd", CLAMD_HOST="127.0.0.1", CLAMD_PORT="9", CLAMD_TIMEOUT_SECONDS="1")
    r = account.client.post(
        account.url("/documents"), content=MAKERS["txt"](), headers={**account.headers, "X-Filename": "a.txt"}
    )
    assert r.status_code == 422
    assert account.get("/documents").json()["total"] == 0


def test_document_quota(account: Account, settings_env: Callable[..., None]) -> None:
    settings_env(MAX_DOCUMENTS_PER_WORKSPACE="1")
    account.upload(MAKERS["txt"](), "one.txt", auto_scan=False)
    account.upload(MAKERS["txt"](), "two.txt", expect=409, auto_scan=False)


def test_server_wide_storage_cap_protects_a_shared_database(
    account: Account, settings_env: Callable[..., None]
) -> None:
    first = account.upload_fixture("txt")
    settings_env(MAX_TOTAL_STORAGE_BYTES="1")
    refused = account.upload(MAKERS["txt"](), "two.txt", expect=507, auto_scan=False)
    assert "storage is full" in refused["detail"]
    assert account.post(f"/documents/{first['id']}/exports", json={"allow_pending": True}).status_code == 507


# --------------------------------------------------------------------------- parser isolation


def test_parser_process_enforces_timeout(settings_env: Callable[..., None]) -> None:
    from app.documents import sandbox

    settings_env(PARSER_ISOLATION="process")
    assert sandbox.run("ping", timeout=60) == "pong"
    with pytest.raises(sandbox.ParserError) as exc:
        sandbox.run("sleep", 30, timeout=3)
    assert exc.value.kind == "timeout"


def test_parser_process_parses_documents_and_hides_exception_messages(
    settings_env: Callable[..., None],
) -> None:
    from app.documents import sandbox

    settings_env(PARSER_ISOLATION="process")
    ex = sandbox.run(
        "extract", "docx", MAKERS["docx"](), {"max_pdf_pages": 10, "max_spreadsheet_cells": 1000}, []
    )
    assert any(PII["email"] in s.text for s in ex.segments)
    with pytest.raises(sandbox.ParserError) as err:
        sandbox.run(
            "extract",
            "pdf",
            b"%PDF-1.7\n" + b"\x00" * 100,
            {"max_pdf_pages": 10, "max_spreadsheet_cells": 10},
            [],
        )
    assert "\x00" not in err.value.message


@pytest.mark.skipif(sys.platform == "win32", reason="RLIMIT_AS is POSIX-only")
def test_parser_process_enforces_memory_limit(settings_env: Callable[..., None]) -> None:
    from app.documents import sandbox

    settings_env(PARSER_ISOLATION="process", PARSER_MEMORY_MB="256")
    with pytest.raises(sandbox.ParserError) as exc:
        sandbox.run("allocate", 1024, timeout=60)
    assert exc.value.kind in ("memory", "crash")


# --------------------------------------------------------------------------- custom recognizers


@pytest.mark.parametrize(
    "pattern",
    [r"(a+)+$", r"(\w*)*x", r"(a|aa)+b", r"(\d+)\1", r"x*", r"[unclosed", r".*.*.*a"],
)
def test_dangerous_or_invalid_patterns_are_rejected(account: Account, pattern: str) -> None:
    r = account.post("/recognizers", json={"name": "Bad", "entity_type": "BAD_PATTERN", "pattern": pattern})
    assert r.status_code == 422, pattern


def test_builtin_entity_types_cannot_be_overridden(account: Account) -> None:
    r = account.post("/recognizers", json={"name": "x", "entity_type": "EMAIL_ADDRESS", "pattern": "abc"})
    assert r.status_code == 422


def test_custom_recognizer_finds_values_in_scans(account: Account) -> None:
    rec = account.post(
        "/recognizers",
        json={
            "name": "Employee ID",
            "entity_type": "EMPLOYEE_ID",
            "pattern": r"\bEMP-\d{6}\b",
            "score": 0.85,
        },
    )
    assert rec.status_code == 201
    test = account.post("/recognizers/test", json={"pattern": r"\bEMP-\d{6}\b", "sample": "id EMP-123456 ok"})
    assert test.status_code == 200 and test.json()["matches"][0]["text"] == "EMP-123456"
    doc = account.upload(b"Approved by EMP-004211 on Monday.\n", "memo.txt")
    found = [f for f in account.findings(doc["id"]) if f["entity_type"] == "EMPLOYEE_ID"]
    assert found and found[0]["method"] == "custom" and found[0]["category"] == "custom"
    assert account.patch(f"/recognizers/{rec.json()['id']}", json={"enabled": False}).status_code == 200
    assert account.delete(f"/recognizers/{rec.json()['id']}").status_code == 204


# --------------------------------------------------------------------------- auth and headers


def test_security_headers_and_no_store(account: Account) -> None:
    r = account.get("/documents")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "no-store" in r.headers["cache-control"]
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_unauthenticated_requests_are_rejected(client: Any) -> None:
    import uuid

    assert client.get(f"/api/workspaces/{uuid.uuid4()}/documents").status_code == 401
    assert client.get("/api/auth/me").status_code == 401


def test_refresh_requires_csrf_header(account: Account) -> None:
    r = account.client.post("/api/auth/refresh")
    assert r.status_code in (401, 403)


def test_filenames_are_kept_out_of_urls(account: Account) -> None:
    """Upload uses a header for the name; no route takes a file name in its path or query."""
    from app.main import create_app

    app = create_app()
    paths = [getattr(r, "path", "") for r in app.routes]
    assert not any("filename" in p for p in paths)
    assert FILENAMES["txt"] == "record.txt"


def test_db_schema_keeps_tables_apart_in_a_shared_database() -> None:
    """DB_SCHEMA lets PrivacyLens share one PostgreSQL database with another app (e.g. one free Render database)."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    from pydantic import ValidationError
    from sqlalchemy import create_engine, text

    from app.config import Settings

    for bad in ("Public;drop", "pg_catalog", "a-b", "1abc"):
        with pytest.raises(ValidationError, match="DB_SCHEMA"):
            Settings(_env_file=None, db_schema=bad)  # type: ignore[call-arg]
    assert Settings(_env_file=None, db_schema="  ").db_schema is None  # type: ignore[call-arg]

    schema = "pl_schema_check"
    url = os.environ["DATABASE_URL"]
    admin = create_engine(url)
    with admin.begin() as conn:
        conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
    try:
        env = {**os.environ, "DB_SCHEMA": schema}
        backend = Path(__file__).resolve().parents[1]
        done = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=backend,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stderr[-2000:]
        with admin.connect() as conn:
            tables = set(
                conn.scalars(
                    text("SELECT table_name FROM information_schema.tables WHERE table_schema = :s"),
                    {"s": schema},
                )
            )
            # The same table names already exist in the default schema (the test database): no clash.
            assert {"alembic_version", "users", "workspaces", "documents", "findings"} <= tables
            count = conn.scalar(
                text("SELECT count(*) FROM information_schema.tables WHERE table_name = 'documents'")
            )
            assert count == 2
        settings = Settings(_env_file=None, database_url=url, db_schema=schema)  # type: ignore[call-arg]
        engine = create_engine(settings.database_url, connect_args=settings.db_connect_args())
        with engine.connect() as conn:
            assert conn.scalar(text("SELECT current_schema()")) == schema
            assert conn.scalar(text("SELECT version_num FROM alembic_version"))
            assert conn.scalar(text("SELECT count(*) FROM documents")) == 0
        engine.dispose()
    finally:
        with admin.begin() as conn:
            conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
        admin.dispose()
