# PrivacyLens AI: project review and privacy/security audit

Review date: **15 December 2026**. Scope: detection quality, redaction completeness, verification, data protection, access control, AI data sharing, upload safety, the web UI, and readiness for GitHub and Render.

The conclusions below come from automated tests (114 backend, 10 frontend), an end-to-end smoke test (79 checks on all five formats) run against both the development server and the Docker image, and a manual pass through every page of the UI. **Every document used is synthetic.** Nothing here claims detection accuracy or compliance beyond what was actually verified.

---

## 1. Detection

| Topic | Implementation | Verified by |
|---|---|---|
| Recognizers | Presidio `AnalyzerEngine` with the local spaCy model (`en_core_web_sm`, never downloaded at runtime), plus PrivacyLens rule recognizers for UK/US identifiers, financial data and secrets, and per-workspace custom regexes. | `test_true_positives`, `test_secrets_formats`, `test_custom_recognizer_finds_values_in_scans` |
| Checksums | Card numbers (Luhn), IBAN (mod 97), NHS number (mod 11) and similar are validated; invalid numbers are not reported as valid. | `test_invalid_card_and_iban_checksums_are_not_reported_as_valid` |
| False positives | Version numbers, build numbers, prices, counts and internal references produce no findings; overlapping matches are resolved (longest / strongest wins, a street address is not split by a person name). | `test_harmless_lines_have_no_findings`, `test_common_false_positive_traps`, `test_street_address_is_not_split_by_person_names` |
| Explainability | Every finding has a type, category, confidence, method (pattern, checksum, NER, context, custom, AI, manual), explanation, location and masked preview. | `test_findings_carry_confidence_category_method_and_position` |
| Settings | Confidence threshold and disabled types per workspace. | `test_threshold_filters_low_confidence`, `test_disabled_entity_types_are_dropped` |
| Non-English text | Structured identifiers (emails, IBANs, cards, keys) are found in any language; names are English-model only. | `test_multilingual_text_structured_identifiers_are_found` |

**Fixed during the audit**
- A password inside a connection string (`postgres://user:S3cr3t-Pass@db.example.com`) was reported as an *email address*. Matches preceded by `scheme://user:` are now left to the connection-string and password recognizers.
- Presidio logged a warning for every entity the language model does not support. The entity list is now intersected with what the analyzer supports.

**Known false negatives (documented, tested where possible)**
- Spelled-out numbers ("seven seven zero zero…") are not detected (`test_known_false_negative_spelled_out_numbers` asserts this so a change in behaviour is noticed).
- Names the small English model does not recognise, and names in other languages.
- Anything in images or scanned pages (no OCR); text drawn as vector outlines.

## 2. Redaction and verification

| Format | What is cleaned | Verified by |
|---|---|---|
| PDF | PyMuPDF `apply_redactions` removes text, covered line art and image pixels; then metadata, XMP, annotations, links, widgets, embedded files, JavaScript and hidden/OCR text layers are removed; the file is rewritten with `garbage=4` so old objects are gone. | `test_pdf_redaction_removes_text_layer_hidden_text_annotations_metadata_and_attachments`, `test_pdf_verifier_detects_text_left_in_metadata_only` |
| DOCX | Values replaced across split runs in body, tables, headers, footers, foot/endnotes, comments, tracked changes and field codes; every XML part swept (hyperlink targets included); properties cleared; authors optionally anonymised. | `test_docx_split_runs_hidden_text_comments_headers_hyperlinks_and_properties` |
| XLSX | Cells, formulas, comments, hyperlinks, headers/footers, defined names and sheet titles on every sheet including hidden ones; cached results dropped; ZIP sweep. | `test_xlsx_hidden_sheet_comments_footer_formula_hyperlink_and_properties` |
| CSV / TXT | Cell or text replacement, structure kept; optional formula neutralisation. | `test_csv_formula_injection_is_neutralised_and_structure_kept` |
| All | **Every occurrence** of a confirmed value is removed, not only the detected span; replacement text styles; nothing pending is redacted; pending findings block export unless explicitly allowed (with a warning on the export). | `test_every_occurrence_of_a_confirmed_value_is_removed_even_without_a_span`, `test_full_redaction_leaves_no_trace`, `test_allow_pending_export_keeps_pending_values_and_warns`, `test_full_workflow_per_format` |
| Verifier | Re-extracts the export and searches text, plain-text extraction, PDF search, every PDF object and stream, every OOXML part and metadata; any hit discards the export. The original's SHA-256 is re-checked. | `test_verifier_fails_when_a_value_survives`, smoke test (“redacted text has no confirmed values” for all 5 formats) |

**Fixed during the audit**
- In PDF exports the replacement labels (for example `[EMAIL_ADDRESS]`) were extracted at the end of the page text, because PyMuPDF appends them to the content stream. PDF text is now extracted in reading order (`sort=True`), so labels appear where the value was, in both the preview and the export preview.

**Residual risks**
- Images that do not overlap a confirmed box are kept and may show personal data. DOCX images, charts and embedded objects are reported as warnings, not inspected.
- openpyxl does not preserve charts, images or pivot layouts in XLSX exports.

## 3. Data protection

| Area | Result | Verified by |
|---|---|---|
| Encryption at rest | Originals, exports and finding text are unreadable in the database without the key; a wrong key cannot decrypt. | `test_documents_findings_and_exports_are_encrypted_at_rest`, `test_wrong_master_key_cannot_read_documents` |
| Secure deletion | Deleting a document removes its blobs, wrapped keys, findings and exports; filesystem storage overwrites files before unlinking. | `test_secure_deletion_removes_blobs_and_keys`, `test_filesystem_backend_overwrites_and_removes_files`, smoke test |
| Retention | Sweeper deletes expired documents and exports; shorter periods apply to existing items. | `test_retention_sweep_deletes_expired_documents_and_exports`, `test_shorter_retention_applies_to_existing_documents`, `test_export_retention_change_applies_to_existing_exports` |
| Account deletion | Sole-owned workspaces and their documents are deleted. | `test_delete_account_deletes_sole_owned_workspace` |
| Logs | A scan, review and export of documents full of fake PII produce logs without any document text, value or file name. Also checked on the Docker container logs after the smoke test (0 matches). | `test_logs_never_contain_document_content_or_file_names` |
| Masking | Lists carry masked previews only; reveal is member-only and audited. | `test_reveal_returns_values_and_is_audited`, smoke test (“list never carries values”) |

**Fixed during the audit**
- **Document text in debug logs.** With `LOG_LEVEL=DEBUG`, Presidio and spaCy log the analysed text. Their loggers (and PyMuPDF's) are now pinned to WARNING regardless of the app's log level. This is covered by the log test.
- **Viewers could read original text.** The extracted-content and PDF page-image endpoints only required workspace membership, so a viewer could read what the masked findings were hiding. Both now require the member role (added to `test_viewer_is_read_only_but_can_download_exports`).
- **Exports could outlive their retention setting.** Changing the export retention period did not update existing exports, and an export could be kept longer than its document. Both are fixed and tested.

## 4. Access control and application security

| Area | Result | Verified by |
|---|---|---|
| Workspace isolation / IDOR | Documents, findings and exports of another workspace return 404; finding IDs from another document are ignored in bulk actions. | `test_other_workspace_cannot_reach_documents_findings_exports`, `test_finding_ids_from_another_document_are_ignored`, smoke test |
| RBAC | Viewer read-only (masked); member cannot change privacy settings or patterns. | `test_viewer_is_read_only_but_can_download_exports`, `test_member_cannot_change_privacy_settings_or_recognizers` |
| Uploads | Wrong type, empty, oversize, renamed binaries, ZIP bombs, path traversal, macros and XXE are rejected; file names sanitised and never put in URLs; malware scanner fails closed; quotas. | `test_upload_validation_rejects_bad_files`, `test_zip_bomb_macro_and_path_traversal_are_rejected`, `test_xml_external_entities_are_refused`, `test_filename_is_sanitised`, `test_malware_scanner_fails_closed`, `test_document_quota`, `test_filenames_are_kept_out_of_urls` |
| Parser isolation | Child process with timeout; exception messages (which may quote content) are hidden; memory limit on POSIX. | `test_parser_process_enforces_timeout`, `test_parser_process_parses_documents_and_hides_exception_messages`, `test_parser_process_enforces_memory_limit` (skipped on Windows, runs in CI on Linux) |
| ReDoS | Dangerous custom patterns refused; built-in types cannot be overridden. | `test_dangerous_or_invalid_patterns_are_rejected`, `test_builtin_entity_types_cannot_be_overridden` |
| Web | Security headers, `no-store`, auth required, CSRF header on refresh. | `test_security_headers_and_no_store`, `test_unauthenticated_requests_are_rejected`, `test_refresh_requires_csrf_header` |
| Static analysis | `bandit -ll`: no medium/high issues. `pip-audit`: no known vulnerabilities (the spaCy model wheel is not on PyPI and cannot be audited). `npm audit --omit=dev`: 0 vulnerabilities. | CI |

## 5. AI data sharing

| Rule | Verified by |
|---|---|
| AI is off by default; without a key every summary is rule-based and no request is made. | `test_ai_is_off_by_default_and_summary_falls_back_to_rules`, `test_no_network_calls_without_configuration` |
| Metadata mode sends no values, names, previews or text (the recorded request is inspected). | `test_metadata_mode_sends_no_values_names_or_text` |
| Content mode needs the server flag **and** admin consent. | `test_content_mode_requires_server_flag_and_consent` |
| Suggestions get text with detected values replaced by placeholders, and only create pending findings that must occur in the document. | `test_suggest_sends_placeholdered_text_and_creates_only_pending_findings` |
| Classification is advisory; a prompt-injection line in a document cannot change decisions. | `test_classify_is_advisory_only`, `test_prompt_injection_in_document_cannot_change_decisions` |
| Provider errors are reported without leaking keys or content; daily quota. | `test_provider_errors_are_reported_without_leaking`, `test_ai_daily_quota` |

**Not verified: no real Anthropic, OpenAI or Gemini request has been made.** All providers were exercised with fakes. Before enabling AI on a real deployment, run one task per provider with a synthetic document and read the provider's data-processing terms.

## 6. Web UI (manual pass, 15 Dec 2026)

Every page was used in a browser against the real backend with the synthetic samples: registration, dashboard, library (search, filters, status, delete), document review (filters, reveal, per-row and bulk decisions, edit dialog, confirm recommended), preview (highlighted text, PDF pages with boxes, select-to-redact), export (options, allow-pending, verification report, redacted preview, download), AI tab (rule-based summary, request preview), privacy settings (retention, custom pattern with tester), settings (usage, audit log) and export history.

**Fixed during the manual pass**
- The PDF page image reloaded in an endless loop (an effect depended on a function recreated on every render). It now depends on the URL string.

## 7. Deployment readiness

| Item | Status |
|---|---|
| Docker image (`docker compose up --build`) | ✅ built and healthy; smoke test 79/79; ~193 MiB RAM after a full run; image 869 MB (spaCy, PyMuPDF) |
| Render Blueprint | Free web service + free PostgreSQL, secrets generated by Render, AI keys `sync: false`, `AI_ALLOW_DOCUMENT_CONTENT=false`, database storage (no ephemeral disk), smaller limits for 512 MB. CI validates these rules. **Not deployed yet.** |
| CI | Backend (ruff, mypy, bandit, migrations, pytest, pip-audit), frontend (eslint, tsc, vitest, build, npm audit), config checks, Docker build + smoke test. **Not run yet** (the repository is not on GitHub yet). |
| Secrets | None in the repository; `.env` ignored; documents other than `samples/synthetic_*` ignored. |

## 8. Licensing

PrivacyLens is MIT-licensed. **PyMuPDF is AGPL-3.0** (or commercial). Running a modified PrivacyLens as a network service means the AGPL terms apply to the combined work; a commercial deployment that cannot meet them needs a PyMuPDF commercial licence. This is stated in the README, LICENSE and SECURITY.md.
