# PrivacyLens AI

PrivacyLens AI finds personal data and secrets in **PDF, DOCX, XLSX, CSV and TXT** documents, lets a person review every finding, and then produces a **truly redacted copy**: the confirmed text is removed from the file itself, not hidden under a black box. Each export is opened again and searched for the redacted values before it can be downloaded.

- Detection runs **on your server** (Microsoft Presidio, spaCy and custom recognizers). No document is sent anywhere to be scanned.
- **Nothing is redacted until a person confirms it.**
- External AI (Anthropic, OpenAI or Gemini) is **optional and off by default**. Document text can only reach it if the server operator allows it *and* a workspace admin turns it on with explicit consent.

[![CI](https://github.com/OlehDatsyk/privacylens-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/OlehDatsyk/privacylens-ai/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688) ![React 19](https://img.shields.io/badge/React-19-61dafb) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Live demo:** https://privacylens-ai-5olh.onrender.com (Render free tier: the first request after a quiet spell can take about a minute). It is a **demo for synthetic documents only**: it shares a small free database with other demo apps, keeps documents for 3 days and exports for 1 day, and caps uploads at 5 MB. **Do not upload real personal data to it.**

> **Detection is not perfect.** PrivacyLens can miss sensitive information and can flag harmless text. It does not by itself make a document compliant with GDPR, HIPAA or any other law. Review every document before you share it.
>
> Every document in this repository is **synthetic**: invented names, reserved phone ranges, published test card numbers and made-up keys.

## What it does

| Area | What you get |
|---|---|
| **Upload** | PDF, Word (.docx), Excel (.xlsx), CSV and text files up to 20 MB (configurable). Files are checked by content (not by extension), size and page/cell limits, ZIP-bomb guards for DOCX/XLSX, and rejected if encrypted or macro-enabled. Parsing happens in a separate, time- and memory-limited process. Optional ClamAV scanning. |
| **Detection** | 24 types in 5 categories: **contact** (email, phone, IP), **identity** (names, date of birth, US SSN, UK NHS, NI number and passport), **location** (street addresses, postcodes, places), **financial** (card numbers with Luhn check, IBAN with checksum, sort codes, account numbers, SWIFT/BIC, crypto wallets) and **secrets** (API keys, access tokens, passwords, private keys, connection strings, high-entropy strings). Each finding shows its confidence, the detection method and why it was flagged. |
| **Everywhere in the file** | Body text, tables, headers, footers, footnotes, comments, tracked changes, hyperlinks, document properties, hidden sheets, rows and columns, formulas, PDF annotations, form fields and metadata. |
| **Review** | Filter by status, category, type and confidence. Confirm, reject, ignore, edit the detected text or type, set a replacement, apply a decision to every finding with the same value, multi-select bulk actions, or add anything that was missed (also by selecting text in the preview). Values are masked in lists and shown only on request, which is audited. |
| **Preview** | The extracted text with every finding highlighted by status, and PDF page images with the finding boxes drawn on top. |
| **Redaction** | **PDF**: PyMuPDF `apply_redactions` removes the text, covered vector graphics and image pixels, then metadata, XMP, annotations, links, form fields, attachments, JavaScript and hidden text are scrubbed and the file is rewritten without old objects. **DOCX/XLSX**: values are replaced in every XML part, properties are cleared and authors can be anonymised. **CSV**: optional formula neutralisation. Every occurrence of a confirmed value is removed, not only the one that was detected. |
| **Verification** | Each export is re-extracted and searched for every redacted value in text, raw PDF objects and streams, XML parts and metadata. If anything is still recoverable, the export is discarded and the report says where. The stored original is re-checked by SHA-256. |
| **Workspaces** | Owner, admin, member and viewer roles. Viewers only see masked findings and existing exports. Every query is scoped to the workspace. |
| **Privacy settings** | AI mode (off / metadata only / document content with consent), retention for documents and exports, confidence threshold, detected types, default replacement text and custom regex patterns with a safe tester. |
| **History** | Scan history, export history with download counts and verification reports, and an audit log (who uploaded, viewed, revealed, confirmed, exported, downloaded or deleted what). |
| **AI assistant (optional)** | A privacy risk summary (metadata only), a second opinion on uncertain findings, and suggestions for missed items. The exact request can be previewed first. AI output is advisory: it never confirms or redacts anything. Without AI, a rule-based summary is produced. |

## Quick start (Docker, about 5 minutes)

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/).

- **Windows:** double-click `Start App.bat`.
- **macOS:** double-click `Start App (Mac).command`.
- **Any OS:**

  ```bash
  cp .env.example .env   # then set JWT_SECRET_KEY, DATA_ENCRYPTION_KEY and POSTGRES_PASSWORD
  docker compose up -d --build
  ```

Open <http://localhost:8102>, create an account and upload one of the files in [`samples/`](samples) (for example `synthetic_contract.pdf`). Review the findings, confirm them, and create a redacted export from the **Export** tab.

> **Keep `DATA_ENCRYPTION_KEY` safe.** Every stored document is encrypted with keys derived from it. If it is lost, the documents cannot be read again.

Local development without Docker, every setting and the Render deployment are described in **[INSTRUCTION.md](INSTRUCTION.md)**.

## Architecture

```
React 19 + TypeScript + Vite + Tailwind 4   (served by FastAPI as static files)
        │  JWT access token in memory, refresh token in an httpOnly SameSite=Strict cookie, CSRF header
FastAPI (Python 3.12, Pydantic v2) ─ routers → services → detection (Presidio + spaCy + custom recognizers)
        │                                              → documents (isolated parser process: extract, redact, verify)
        │  SQLAlchemy 2 + Alembic                      → ai (optional providers, strict JSON validation)
PostgreSQL 17  (documents and exports as AES-256-GCM encrypted blobs, finding text Fernet-encrypted)
```

- **One process, no Redis.** Scans and exports run in a small in-process worker pool. A job interrupted by a restart is resumed at startup. A retention sweeper deletes expired documents and exports.
- **Untrusted files never touch the web process.** Extraction, redaction and verification run in a spawned child process with a timeout (and a memory limit on Linux).
- **Encryption at rest.** Every file has its own data key, wrapped with a key derived from `DATA_ENCRYPTION_KEY`. Deleting a file destroys its key (crypto-shredding).

## Project layout

```
backend/   FastAPI app (app/), Alembic migrations, tests (116), scripts (smoke test, sample generator)
frontend/  React app (src/pages, src/components, src/lib), Vitest tests
samples/   synthetic documents (PDF, DOCX, XLSX, CSV, TXT) with fake personal data and fake secrets
docker/    container entrypoint (migrations, then uvicorn)
render.yaml (own Render DB), render-shared-db.yaml (existing Render DB, own schema), docker-compose.yml, Dockerfile, .github/workflows/ci.yml
```

## Tests and checks

| Check | Result (15 Dec 2026) |
|---|---|
| Backend `pytest`: 116 tests (detection 31, security 34, redaction 23, API flow 19, AI 9) | ✅ all pass in CI on Linux (1 Linux-only memory-limit test skips on Windows) |
| `ruff check`, `ruff format --check`, `mypy app tests` (52 files), `bandit -ll`, `pip-audit` | ✅ clean |
| Alembic upgrade → downgrade → upgrade → `alembic check` (no drift) | ✅ |
| Frontend ESLint, `tsc`, Vitest (10 tests), production build, `npm audit` | ✅ |
| Docker Compose stack + `backend/scripts/smoke_test.py` (79 end-to-end checks on all 5 formats) | ✅ 79/79 |
| Same smoke test against the live Render deployment (synthetic samples only), 15 Dec 2026 | ✅ 79/79 |

AI providers are **mocked** in tests: no network, no keys and no costs. See [PROJECT_REVIEW.md](PROJECT_REVIEW.md) for the full audit, including what has *not* been verified.

## Limitations (honest list)

- **Detection can miss things.** Known gaps: spelled-out numbers ("seven seven zero zero..."), unusual formats, names that the English model does not recognise, non-English text (pattern detection only), and anything inside images.
- **No OCR.** Scanned PDFs and images inside documents are not read. Images that do not overlap a confirmed redaction are kept and may contain personal data. DOCX images, charts and embedded objects are not inspected (they are listed as warnings).
- **XLSX exports** are written by openpyxl: charts, images and pivot layouts are not preserved.
- **AI has been tested with fake providers only.** No real Anthropic, OpenAI or Gemini call has been made.
- **Secure deletion is crypto-shredding.** Database backups made before a deletion can still hold the encrypted data until they expire. Encryption at rest is not end-to-end encryption: the server decrypts documents to process them.
- Rate limits are in memory, which is correct for a single instance only.

## Security

See [SECURITY.md](SECURITY.md). Briefly: Argon2 passwords, per-file envelope encryption, RBAC with workspace isolation, masked findings with audited reveal, audit log, rate limits, logs that never contain document text or values, isolated document parsing, safe XML parsing (no DTDs or entities), regex safety checks, strict CSP, CSRF protection and CSV injection protection.

## License

[MIT](LICENSE). PrivacyLens uses [PyMuPDF](https://pymupdf.readthedocs.io/), which is licensed under the **GNU AGPL v3** (or a commercial licence from Artifex). If you run a modified version as a network service, the AGPL obligations apply to the combined work. See [LICENSE](LICENSE).
