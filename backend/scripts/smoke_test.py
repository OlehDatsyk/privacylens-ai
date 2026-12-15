"""End-to-end smoke test against a running PrivacyLens AI server (Docker, Render or local).

    python backend/scripts/smoke_test.py http://127.0.0.1:8102

Through the public API only, it creates two throwaway accounts and checks: health and readiness, the web UI,
upload and scan of every SYNTHETIC sample in samples/ (PDF, DOCX, XLSX, CSV, TXT), that known fake values are
found, that nothing is redacted before confirmation, confirm-all, a verified export per format whose
re-extracted text no longer contains the confirmed values, download, a rule-based AI summary (no AI provider is
called), that one workspace cannot read another's documents, and secure deletion.

No real personal data and no AI provider are used. Needs only httpx.
"""

from __future__ import annotations

import secrets
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
FILES = [
    "synthetic_notes.txt",
    "synthetic_customers.csv",
    "synthetic_customers.xlsx",
    "synthetic_letter.docx",
    "synthetic_contract.pdf",
]
# Fake values embedded in every sample (see backend/tests/fixtures.py).
EMAIL = "eleanor.whitfield@example.com"
CARD = "4111 1111 1111 1111"
HEADERS = {"X-PL-Client": "web"}


class RetryingClient(httpx.Client):
    """Hosting proxies sometimes drop an idle keep-alive connection: retry a read-only request once."""

    def send(self, request: httpx.Request, **kw: Any) -> httpx.Response:
        try:
            return super().send(request, **kw)
        except (httpx.RemoteProtocolError, httpx.ConnectError, httpx.ReadError):
            if request.method not in ("GET", "HEAD"):
                raise
            print(f"..    retrying {request.method} after a dropped connection")
            return super().send(request, **kw)


class Smoke:
    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/")
        self.http = RetryingClient(base_url=self.base, timeout=120, follow_redirects=False, headers=HEADERS)
        self.passed = 0

    def check(self, label: str, ok: bool, detail: Any = "") -> None:
        if not ok:
            print(f"FAIL  {label}  {str(detail)[:500]}")
            sys.exit(1)
        self.passed += 1
        print(f"ok    {label}")

    def account(self) -> dict[str, Any]:
        email = f"smoke-{secrets.token_hex(4)}@example.com"
        r = self.http.post(
            "/api/auth/register",
            json={
                "email": email,
                "password": "Smoke-" + secrets.token_urlsafe(12),
                "full_name": "Smoke Test",
            },
        )
        self.check(f"register {email}", r.status_code == 201, r.text)
        headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
        workspaces = self.http.get("/api/workspaces", headers=headers).json()
        return {"headers": headers, "ws": f"/api/workspaces/{workspaces[0]['id']}"}

    def call(self, acc: dict[str, Any], method: str, path: str, **kw: Any) -> httpx.Response:
        return self.http.request(
            method, acc["ws"] + path, headers={**acc["headers"], **kw.pop("headers", {})}, **kw
        )

    def wait(
        self, acc: dict[str, Any], path: str, done: Any, label: str, timeout: float = 240
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            body = self.call(acc, "GET", path).json()
            if done(body):
                return dict(body)
            if time.monotonic() > deadline:
                self.check(label, False, body)
            time.sleep(1.5)

    def run(self) -> None:
        r = self.http.get("/api/health")
        self.check("health", r.status_code == 200, r.text)
        r = self.http.get("/api/health/ready")
        ready = r.json()
        self.check("readiness (database, migrations, encryption key)", r.status_code == 200, r.text)
        print(
            f"      detection: {ready['checks'].get('detection')}  storage: {ready['checks'].get('storage')}"
        )
        r = self.http.get("/")
        self.check("web UI is served", r.status_code == 200 and '<div id="root">' in r.text, r.status_code)
        r = self.http.get("/api/meta")
        self.check("meta lists five formats", r.status_code == 200 and len(r.json()["formats"]) == 5, r.text)

        a, b = self.account(), self.account()
        for name in FILES:
            content = (SAMPLES / name).read_bytes()
            r = self.call(
                a,
                "POST",
                "/documents",
                content=content,
                headers={"X-Filename": quote(name), "Content-Type": "application/octet-stream"},
            )
            self.check(f"{name}: upload accepted", r.status_code in (201, 202), r.text)
            doc_id = r.json()["id"]
            doc = self.wait(
                a,
                f"/documents/{doc_id}",
                lambda d: d["status"] in ("scanned", "failed"),
                f"{name}: scan finished",
            )
            self.check(f"{name}: scanned", doc["status"] == "scanned", doc)
            findings = self.call(a, "GET", f"/documents/{doc_id}/findings?limit=500").json()
            items = findings["items"]
            self.check(
                f"{name}: findings are pending until reviewed",
                items and all(f["status"] == "pending" for f in items),
            )
            self.check(f"{name}: list never carries values", EMAIL not in str(findings))
            types = {f["entity_type"] for f in items}
            expected = {"EMAIL_ADDRESS"} | ({"CREDIT_CARD"} if name != "synthetic_customers.xlsx" else set())
            self.check(
                f"{name}: known fake values found ({', '.join(sorted(expected))})", expected <= types, types
            )

            r = self.call(a, "POST", f"/documents/{doc_id}/exports", json={})
            self.check(f"{name}: export refused while findings are pending", r.status_code == 409, r.text)
            r = self.call(
                a,
                "POST",
                f"/documents/{doc_id}/findings/bulk",
                json={"action": "confirm", "status": "pending"},
            )
            self.check(
                f"{name}: confirm all", r.status_code == 200 and r.json()["updated"] == len(items), r.text
            )
            r = self.call(a, "POST", f"/documents/{doc_id}/exports", json={})
            self.check(f"{name}: export created", r.status_code in (201, 202), r.text)
            export = self.wait(
                a,
                f"/exports/{r.json()['id']}",
                lambda e: e["status"] in ("completed", "failed"),
                f"{name}: export finished",
            )
            self.check(f"{name}: export verified", export["status"] == "completed", export)
            text = self.call(a, "GET", f"/exports/{export['id']}/content?limit=2000").text
            self.check(
                f"{name}: redacted text has no confirmed values", EMAIL not in text and CARD not in text
            )
            r = self.call(a, "GET", f"/exports/{export['id']}/download")
            self.check(f"{name}: download", r.status_code == 200 and len(r.content) > 0, r.status_code)
            if name.endswith((".txt", ".csv")):
                self.check(
                    f"{name}: downloaded file has no confirmed values", EMAIL.encode() not in r.content
                )

            r = self.call(b, "GET", f"/documents/{doc_id}")
            b_ws = b["ws"]
            r2 = self.http.get(f"{a['ws']}/documents/{doc_id}", headers=b["headers"])
            self.check(
                f"{name}: other workspace cannot read it",
                r.status_code == 404 and r2.status_code in (403, 404),
                (b_ws, r.status_code, r2.status_code),
            )

            if name == FILES[0]:
                r = self.call(a, "POST", f"/documents/{doc_id}/ai/summary")
                self.check(
                    "AI summary without a provider is rule-based",
                    r.status_code == 200 and r.json()["result"]["source"] == "rules",
                    r.text,
                )
            r = self.call(a, "DELETE", f"/documents/{doc_id}")
            self.check(f"{name}: delete", r.status_code == 204, r.text)
            r = self.call(a, "GET", f"/exports/{export['id']}/download")
            self.check(f"{name}: export is gone with the document", r.status_code == 404, r.status_code)

        print(f"\nAll {self.passed} checks passed against {self.base}")


if __name__ == "__main__":
    Smoke(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8102").run()
