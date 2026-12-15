# Changelog

All notable changes to PrivacyLens AI are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-15

### Added
- `DB_SCHEMA`: keep every table in its own PostgreSQL schema, to share one database with another app.
- `MAX_TOTAL_STORAGE_BYTES`: server-wide cap on stored documents and exports (HTTP 507 when reached).
- `render-shared-db.yaml`: free Render Blueprint that uses an existing free database in its own schema, with smaller limits.

### Changed
- PyMuPDF is pinned to 2.2+ (the version the test suite runs against).

## [1.0.0] - 2026-12-15

### Added
- Upload and scan of PDF, DOCX, XLSX, CSV and TXT documents with content-based type detection, size/page/cell limits, ZIP-bomb, macro, encryption and XXE protection, optional ClamAV scanning, and parsing in an isolated, time- and memory-limited process.
- Detection of 24 types of personal data and secrets with Microsoft Presidio, the local spaCy English model, checksum-validated recognizers and per-workspace custom regex patterns (with a safe tester).
- Review workflow: confirm, reject, ignore, edit text/type/replacement, apply to the same value, bulk actions, manual additions (also by selecting text in the preview), masked values with audited reveal, rescans that carry decisions over.
- Preview of extracted text with highlighted findings and of PDF pages with finding boxes.
- True redaction for every format (PyMuPDF content removal and scrubbing for PDF, XML-part rewriting for DOCX/XLSX), metadata and author removal, CSV formula neutralisation, and removal of every occurrence of a confirmed value.
- Post-export verification that re-extracts each export and searches it for every redacted value; failing exports are discarded with a report.
- Encryption at rest (per-file AES-256-GCM envelope encryption, Fernet field encryption) with key rotation, crypto-shredding deletion, per-workspace retention with an automatic sweeper.
- Workspaces with owner/admin/member/viewer roles, usage limits, audit log, account and workspace deletion.
- Optional AI assistant (Anthropic, OpenAI, Gemini): metadata-only risk summary, advisory classification, missed-item suggestions; off by default, document content gated by a server flag and recorded admin consent, exact request preview, rule-based fallback.
- React web app (dashboard, library, document review, export history, privacy settings, settings), Docker image, Docker Compose, Render free-tier Blueprint, GitHub Actions CI, Windows/macOS launchers, synthetic samples and an end-to-end smoke test.

### Security
- Third-party loggers (Presidio, spaCy, PyMuPDF) are pinned to WARNING so document text never reaches the logs, even with `LOG_LEVEL=DEBUG`.
- Original-text previews (extracted content and PDF page images) require the member role; viewers only see masked findings.
