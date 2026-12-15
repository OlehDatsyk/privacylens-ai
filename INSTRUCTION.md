# PrivacyLens AI: setup and usage

## 1. Run with Docker (recommended)

Requirements: Docker Desktop (Windows, macOS or Linux).

| How | Steps |
|---|---|
| Windows | Double-click **`Start App.bat`**. On the first run it creates `.env` with random secrets, builds the image, waits for the app, and opens the browser. |
| macOS | Double-click **`Start App (Mac).command`**. If macOS blocks it, right-click and choose Open the first time. |
| Manual | `cp .env.example .env`, then set `JWT_SECRET_KEY`, `DATA_ENCRYPTION_KEY` and `POSTGRES_PASSWORD` to long random values, then run `docker compose up -d --build`. |

The app runs at **http://localhost:8102** (change it with `PL_PORT` in `.env`). It binds to 127.0.0.1 only.

- Stop: `docker compose down`. Documents stay in the `pgdata` volume (encrypted).
- Delete everything, including every stored document: `docker compose down -v`.
- Logs: `docker compose logs -f app`. Logs never contain document text, finding values or file names.

> **Keep `DATA_ENCRYPTION_KEY`.** Documents, exports and finding text are encrypted with keys derived from it. If you lose or change it, they can no longer be read. To rotate it, set `DATA_ENCRYPTION_KEY=new,old`: new data is encrypted with the new key and older data stays readable with the old one. Remove the old key only after everything encrypted with it has expired or been deleted.

## 2. First steps

1. **Create an account.** It gets its own workspace, and you are its owner.
2. **Document library → Choose files.** Try the files in `samples/`. They contain only invented data. Please do not upload real personal data to a demo server.
3. Open the document. The scan runs in the background and the page updates by itself.
4. **Review findings.** Everything starts as *Pending review*. Nothing is redacted until it is confirmed.
   - ✓ **Redact** (confirm), ✕ **Not sensitive** (reject), **Keep on purpose** (ignore), ✎ **Edit** (text, type, replacement, or apply the decision to every finding with the same value).
   - Tick several rows for bulk actions, or use **Confirm recommended** / **Confirm all pending**.
   - **Show values** reveals the real values (masked by default). Every reveal is written to the audit log.
5. **Preview & redaction editor.** Highlighted text by status, and for PDFs the page images with finding boxes. Select any text in the preview to redact something the detectors missed.
6. **Export.** Choose the replacement text and options, then **Create and verify export**. If findings are still pending, you must review them or explicitly tick *Export anyway*. The export is re-opened and searched for every redacted value. Open **Report** to see each check, **Preview** to read the redacted copy, then **Download**.
7. **Privacy settings** (admins): AI mode, retention, confidence threshold, detected types, replacement text and custom patterns.
8. **Settings**: workspace name, usage and limits, members and roles, audit log, profile, password and account deletion.

### Roles

| Role | Can |
|---|---|
| Viewer | See documents, masked findings and existing exports; download exports. Cannot see original text or values. |
| Member | Upload, scan, review, reveal values, add findings, export, download originals, delete documents, run AI tasks allowed by the workspace. |
| Admin | Everything a member can, plus privacy settings, custom patterns, members (member/viewer) and the audit log. |
| Owner | Everything, plus admins/owners and deleting the workspace. |

## 3. Local development (without Docker)

Requirements: Python 3.12, Node 22, PostgreSQL 15+ (or `docker run` as below).

```bash
# PostgreSQL for development and tests (port 5468)
docker run -d --name privacylens-testdb -p 127.0.0.1:5468:5432 \
  -e POSTGRES_USER=privacylens -e POSTGRES_PASSWORD=privacylens -e POSTGRES_DB=privacylens \
  --restart unless-stopped postgres:17-alpine

# Backend
cd backend
python -m venv .venv && . .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev,ner]"                            # "ner" installs the 13 MB English spaCy model
alembic upgrade head
uvicorn app.main:create_app --factory --reload --port 8000

# Frontend (second terminal)
cd frontend
npm install
npm run dev                                            # http://localhost:5173, proxies /api to :8000
```

Without the `ner` extra, detection is pattern-only: names, places and free-form addresses are then not detected. `/api/meta` and the Privacy settings page say which mode is active.

### Checks

```bash
cd backend
pytest -q                      # 116 tests, synthetic documents only, AI providers mocked
ruff check . && ruff format --check . && mypy app tests && bandit -r app -ll -q
alembic check                  # models and migrations are in sync
python -m scripts.make_samples # regenerate samples/ from tests/fixtures.py

cd ../frontend
npm run lint && npm run typecheck && npm test && npm run build

# End-to-end against a running server (local, Docker or Render)
python backend/scripts/smoke_test.py http://127.0.0.1:8102
```

Tests use the database `privacylens_test` (created automatically) on `TEST_DATABASE_URL`, default `postgresql+psycopg://privacylens:privacylens@127.0.0.1:5468/privacylens_test`.

## 4. Settings

All settings are environment variables; see [`.env.example`](.env.example) for the full list with defaults. The important ones:

| Variable | Default | Meaning |
|---|---|---|
| `APP_ENV` | `development` | `production` refuses to start with the development JWT secret or without `DATA_ENCRYPTION_KEY`. |
| `JWT_SECRET_KEY` | dev value | At least 32 random characters in production. |
| `DATA_ENCRYPTION_KEY` | — | Master key for encryption at rest (comma-separated for rotation). Required in production. |
| `DATABASE_URL` | local 5468 | PostgreSQL connection string. |
| `DB_SCHEMA` | — | Keep every table in this schema (created by the migrations), to share one database with another app. |
| `STORAGE_BACKEND` | `database` | `database`: encrypted blobs in PostgreSQL. `filesystem`: encrypted files in `STORAGE_DIR` (needs a persistent disk). |
| `PROCESSING_MODE` | `background` | `inline` only for tests. |
| `PARSER_ISOLATION` | `process` | Parse untrusted files in a separate process. `inline` only for tests. |
| `PARSER_TIMEOUT_SECONDS` / `PARSER_MEMORY_MB` | 180 / 768 | Per job. The memory limit applies on Linux/macOS. |
| `MAX_UPLOAD_BYTES`, `MAX_PDF_PAGES`, `MAX_SPREADSHEET_CELLS`, `MAX_TEXT_CHARS`, `MAX_ZIP_*` | see file | Upload and decompression limits. |
| `NER_ENABLED`, `SPACY_MODEL` | `true`, `en_core_web_sm` | Language model for names and places. The model is never downloaded at runtime. |
| `MALWARE_SCANNER` | `none` | `clamd` to scan uploads with a ClamAV daemon (`CLAMD_HOST`, `CLAMD_PORT`). Fails closed by default. |
| `MAX_TOTAL_STORAGE_BYTES` | 0 (no cap) | Server-wide cap on stored documents and exports; uploads and exports get HTTP 507 when it is reached. |
| `DEFAULT_RETENTION_DAYS` / `EXPORT_RETENTION_DAYS` | 30 / 7 | Defaults for new workspaces; admins can change them per workspace. |
| `AI_PROVIDER` | `auto` | `auto` uses the first provider with a key; `none` disables AI. |
| `AI_ALLOW_DOCUMENT_CONTENT` | `false` | Server-wide switch. When false, AI can only ever receive finding metadata. |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY` | — | Optional. Billed by the provider. |

### How AI is gated

1. The server has no AI key → only rule-based summaries; nothing leaves the server.
2. A key is set → a workspace admin may choose **Metadata only** (types, counts, confidence and review status: no values, previews, file names or text).
3. `AI_ALLOW_DOCUMENT_CONTENT=true` on the server **and** an admin chooses **Document content** and ticks the consent text → members may run content tasks. The consent time and person are recorded. Before running a task, **Preview request** shows exactly what would be sent. Values that were already detected are replaced with `[TYPE]` placeholders in the document text, and AI suggestions always come back as *pending* findings.

## 5. Deploy to Render (free plan)

The repository contains a Render Blueprint ([`render.yaml`](render.yaml)) for one free Docker web service and one free PostgreSQL database.

1. Push the repository to GitHub.
2. In Render: **New → Blueprint**, connect the repository, **Apply**.
3. Render generates `JWT_SECRET_KEY` and `DATA_ENCRYPTION_KEY`. **Copy `DATA_ENCRYPTION_KEY` to a password manager**: without it, stored documents cannot be read.
4. Wait for the deploy, then open `https://<service>.onrender.com/api/health/ready`. It should report `"status":"ok"`, the migration, `"storage":"database"` and `"encryption_key":"configured"`.
5. Run the smoke test against it: `python backend/scripts/smoke_test.py https://<service>.onrender.com` (it uses synthetic files only and deletes them afterwards).

Free-plan notes:

- The service sleeps after 15 idle minutes; the first request then takes about a minute. Jobs interrupted by a restart are resumed.
- The free database expires after 30 days and holds 1 GB. Documents are stored **in the database** because free web services have no persistent disk (local files disappear on every deploy). The Blueprint therefore uses smaller limits and shorter retention (7 days for documents, 3 for exports).
- AI keys are left empty (`sync: false`). Add one in the Render dashboard only if you want AI; it is billed by the provider.
### Sharing an existing free database

Render allows **one active free PostgreSQL per workspace**. If yours is already used by another app, use [`render-shared-db.yaml`](render-shared-db.yaml) instead (New → Blueprint → Blueprint Path `render-shared-db.yaml`). It takes the connection string of an existing database (`apiatlas-db` in the file; change the name for yours) and puts every PrivacyLens table in its own schema (`DB_SCHEMA=privacylens`).

Trade-offs, acceptable only for a demo with synthetic documents: the apps share the 1 GB, the connection limit and the 30-day expiry, and each app's credentials can reach the other schemas. Documents, exports and finding text stay encrypted with this service's own key, but account emails, file names, audit entries and document statistics are not encrypted. The Blueprint therefore uses smaller limits, 3-day retention (1 day for exports) and `MAX_TOTAL_STORAGE_BYTES` (150 MB).

- Encryption at rest is done by the application. Render's own disk encryption is a separate layer and does not make the service end-to-end encrypted.

## 6. Troubleshooting

| Problem | Fix |
|---|---|
| `DATA_ENCRYPTION_KEY must be set in production` | Set it (at least 32 random characters). |
| *cannot unwrap the file key* | The key changed. Restore the old key, or add it after the new one: `new,old`. |
| Detection mode says `patterns` | Install the `ner` extra (`pip install -e ".[ner]"`), or build the Docker image with the default `WITH_NER=true`. |
| A PDF scan finds nothing | It is probably a scanned image. PrivacyLens has no OCR; check it manually. |
| *Password-protected … not supported* / *Macro-enabled documents are not accepted* | Remove the protection or save as .docx/.xlsx, then upload again. |
| Export *failed verification* | The report lists where a value was still found. The file was discarded. Check those parts manually; for example, text inside an image cannot be removed. |
