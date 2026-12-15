# Security

PrivacyLens AI handles documents that may contain personal data and credentials. This page describes how they are protected, what is *not* protected, and how to report a problem.

## Reporting a vulnerability

Please report security issues privately through GitHub's **Security → Report a vulnerability** on this repository, not in a public issue. Do not include real personal data in a report; use the synthetic files in `samples/` to reproduce problems.

## Data handling

| Topic | What happens |
|---|---|
| **Detection** | Runs on the server with Presidio, spaCy and regex/checksum recognizers. No document content is sent to any third party for detection. The spaCy model is installed with the app and never downloaded at runtime. |
| **Encryption at rest** | Originals and exports: AES-256-GCM with a random data key per file, wrapped with a key derived (HKDF) from `DATA_ENCRYPTION_KEY`. Finding values and context: Fernet, plus an HMAC so equal values can be matched without decrypting. Key rotation: `DATA_ENCRYPTION_KEY=new,old`. |
| **Not end-to-end** | This is application-level encryption at rest. The server decrypts documents to scan, preview and redact them, so anyone who controls the running server and its key can read them. Disk or database encryption by a hosting provider is a separate layer and does not change this. |
| **Masking** | Finding lists only carry masked previews. Real values are returned only by `POST /findings/reveal` (member role or higher, rate-limited, audited). Viewers cannot see original text at all. |
| **Logs** | A logging filter redacts secrets and tokens; third-party loggers (Presidio, spaCy, PyMuPDF) are pinned to WARNING because their debug output can contain document text. Application logs never include document text, finding values, file names or credentials. |
| **AI** | Off by default. Requires a server-side key, then an admin's choice per workspace. Document text can only be sent if the server sets `AI_ALLOW_DOCUMENT_CONTENT=true` **and** an admin enables content mode with recorded consent. The exact request can be previewed. Stored AI results keep IDs and counts, not values. AI never changes a finding's status. PrivacyLens does not train models on documents; AI providers process requests under their own API terms. |
| **Retention** | Every document and export has an expiry date (per-workspace settings). A sweeper deletes expired items every 30 minutes. Users can delete documents, exports, workspaces and their account at any time. |
| **Deletion** | Deleting a file destroys its wrapped data key (crypto-shredding). With filesystem storage the file is also overwritten before it is unlinked. **Limits:** database backups, write-ahead logs and SSD wear-levelling can keep encrypted copies until they are recycled; overwriting is not guaranteed on SSDs or copy-on-write file systems. Without the destroyed key, those copies are not readable. |
| **Redaction** | Only confirmed findings are redacted. PDFs use true redaction (content removal), never an overlay. Every export is re-opened and searched for every redacted value; an export with any match is discarded. The original's SHA-256 is re-checked after each job. |

## Application security

- **Authentication:** Argon2id password hashes; access tokens (15 min) kept in memory; refresh tokens in an httpOnly, SameSite=Strict cookie, rotated on every use, with reuse detection that revokes the whole token family. Login is rate-limited per IP and per email. Password change signs out other sessions.
- **CSRF:** cookie endpoints require the custom `X-PL-Client` header, which browsers can only send cross-site after a CORS preflight that is allowed for the configured origin only, on top of SameSite=Strict.
- **Authorization:** owner, admin, member, viewer roles. Every query filters by workspace; IDs from another workspace return 404.
- **Uploads:** raw body with a hard size limit; type detected from content; page, cell, character and ZIP limits (entries, total size, compression ratio); encrypted and macro-enabled files rejected; optional ClamAV scan (fail closed).
- **Parser isolation:** extraction, redaction, verification and custom-pattern tests run in a spawned child process with a timeout and (on Linux/macOS) an address-space limit, so a malicious or huge file cannot hang or exhaust the web process.
- **XML:** OOXML parts are parsed with DTDs, entity resolution and network access disabled; documents containing a DOCTYPE or ENTITY declaration are rejected (no XXE, no billion laughs).
- **Custom regex:** patterns with back-references, nested quantifiers or other catastrophic-backtracking shapes are refused, and every pattern runs with a time limit in the isolated process.
- **Output safety:** CSV/XLSX exports can neutralise formula injection; downloads use `Content-Disposition: attachment`, `no-store` caching and `nosniff`.
- **Headers:** strict Content-Security-Policy (`script-src 'self'`, `frame-ancestors 'none'`), X-Frame-Options DENY, Referrer-Policy, Permissions-Policy, HSTS on HTTPS.
- **Limits:** per-workspace document count, storage, uploads per hour, scans, exports and AI requests per day; request body limits per route.
- **Audit log:** uploads, views of original content, reveals, review decisions, exports, downloads, deletions, settings changes, member changes and sign-in events. Details never include values.
- **Secrets:** none in the repository. `.env` is git-ignored; production refuses to start with the development JWT secret or without `DATA_ENCRYPTION_KEY`; Render generates both.

## Known limitations

- Detection is automated and incomplete (see the README). A human must review every document.
- No OCR: text in images and scanned pages is not detected or removed. Images that do not overlap a confirmed redaction box are kept.
- Rate limits are in memory (single instance).
- The memory limit for the parser process is not enforced on Windows.

## Third-party licences

PyMuPDF is licensed under the GNU AGPL v3 (or commercially by Artifex). See [LICENSE](LICENSE).
