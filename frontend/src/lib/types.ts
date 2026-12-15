/** Response shapes of the PrivacyLens API. Finding values only appear after an explicit (audited) reveal. */

export type Role = "owner" | "admin" | "member" | "viewer";
export type AIMode = "off" | "metadata" | "content";
export type ReplacementStyle = "label" | "redacted" | "mask";
export type FindingStatus = "pending" | "confirmed" | "rejected" | "ignored";
export type DocumentStatus = "uploaded" | "scanning" | "scanned" | "failed";
export type ScanStatus = "queued" | "extracting" | "detecting" | "completed" | "failed";
export type ExportStatus = "queued" | "redacting" | "verifying" | "completed" | "failed" | "expired";
export type Format = "pdf" | "docx" | "xlsx" | "csv" | "txt";

export interface User {
  id: string;
  email: string;
  full_name: string;
  last_workspace_id: string | null;
  created_at: string;
}

export interface Workspace {
  id: string;
  name: string;
  role: Role;
  ai_mode: AIMode;
  ai_consent_at: string | null;
  retention_days: number;
  export_retention_days: number;
  score_threshold: number;
  disabled_entities: string[];
  replacement_style: ReplacementStyle;
  created_at: string;
}

export interface Usage {
  documents: number;
  max_documents: number;
  storage_bytes: number;
  max_storage_bytes: number;
  scans_today: number;
  scans_per_day: number;
  exports_today: number;
  exports_per_day: number;
  ai_requests_today: number;
  ai_requests_per_day: number;
}

export interface FormatInfo {
  format: Format;
  label: string;
  extensions: string[];
  content_type: string;
  redaction: string;
  limitations: string[];
}

export interface EntityInfo {
  entity_type: string;
  category: string;
  label: string;
  default_action: "redact" | "review";
}

export interface Meta {
  formats: FormatInfo[];
  general_limitations: string[];
  entities: EntityInfo[];
  categories: Record<string, string>;
  methods: Record<string, string>;
  detection: { mode: string; ner: boolean; model: string | null; default_threshold: number };
  ai: {
    configured: boolean;
    provider: string | null;
    model: string | null;
    message: string;
    content_allowed: boolean;
    consent_text: string;
  };
  privacy: string[];
  storage: { backend: string; encryption: string };
  malware_scanner: string;
  parser_isolation: string;
  limits: {
    max_upload_bytes: number;
    max_pdf_pages: number;
    max_spreadsheet_cells: number;
    max_documents_per_workspace: number;
    max_storage_bytes_per_workspace: number;
    [key: string]: number;
  };
}

export interface Scan {
  id: string;
  document_id: string;
  status: ScanStatus;
  progress: number;
  score_threshold: number;
  engine: { mode?: string; ner?: boolean; model?: string | null };
  stats: {
    findings?: number;
    by_category?: Record<string, number>;
    by_entity?: Record<string, number>;
    segments?: number;
    carried_over_decisions?: number;
    seconds?: number;
  };
  warnings: string[];
  error_message: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface FindingCounts {
  pending: number;
  confirmed: number;
  rejected: number;
  ignored: number;
  total: number;
}

export interface DocumentItem {
  id: string;
  filename: string;
  format: Format;
  size_bytes: number;
  sha256: string;
  status: DocumentStatus;
  properties: Record<string, unknown>;
  warnings: string[];
  malware_scan: string;
  latest_scan_id: string | null;
  created_by: string | null;
  created_at: string;
  expires_at: string | null;
  original_stored: boolean;
  latest_scan?: Scan | null;
  finding_counts?: Partial<FindingCounts>;
  exports?: number;
}

export interface FindingLocation {
  kind?: string;
  page?: number;
  start?: number;
  end?: number;
  rects?: number[][];
  line?: number;
  sheet?: string;
  cell?: string;
  removed_on_export?: boolean;
  occurrences?: number;
  [key: string]: unknown;
}

export interface Finding {
  id: string;
  scan_id: string;
  entity_type: string;
  entity_label: string;
  category: string;
  masked_preview: string;
  confidence: number;
  method: string;
  recognizer: string;
  location: FindingLocation;
  segment: string | null;
  location_label: string;
  recommended_action: "redact" | "review";
  explanation: string;
  status: FindingStatus;
  replacement: string | null;
  edited: boolean;
  ai_assessment: { verdict?: "sensitive" | "not_sensitive" | "uncertain"; reason?: string; provider?: string; at?: string };
  reviewed_at: string | null;
  created_at: string;
  value?: string;
  context?: string;
}

export interface FindingList {
  total: number;
  scan_id: string | null;
  items: Finding[];
  summary: { by_status?: Record<string, number>; by_category?: Record<string, number>; by_entity?: Record<string, number> };
}

export interface ContentSegment {
  id: string;
  label: string;
  text: string;
  kind: string | null;
  page: number | null;
  removed_on_export?: boolean;
  findings?: { id: string; start: number; end: number; status: FindingStatus; entity_type: string; category: string }[];
}

export interface ContentPage {
  total_segments: number;
  offset: number;
  truncated: boolean;
  segments: ContentSegment[];
  properties?: Record<string, unknown>;
}

export interface VerificationCheck {
  name: string;
  passed: boolean;
  detail?: string;
}

export interface ExportItem {
  id: string;
  document_id: string;
  scan_id: string | null;
  status: ExportStatus;
  format: Format;
  filename: string;
  options: { style?: ReplacementStyle; neutralize_formulas?: boolean; remove_authors?: boolean; result?: Record<string, unknown> };
  size_bytes: number;
  sha256: string;
  findings_redacted: number;
  occurrences_redacted: number;
  verification: {
    passed?: boolean;
    checks?: VerificationCheck[];
    leaks?: number;
    leak_locations?: string[];
    values_checked?: number;
    verified_at?: string;
  };
  warnings: string[];
  error_message: string;
  download_count: number;
  downloadable: boolean;
  created_by: string | null;
  created_at: string;
  completed_at: string | null;
  expires_at: string | null;
  document_filename?: string;
}

export interface Recognizer {
  id: string;
  name: string;
  entity_type: string;
  pattern: string;
  score: number;
  context_words: string[];
  category: string;
  enabled: boolean;
  created_at: string;
}

export interface AIResult {
  id: string;
  document_id: string;
  task: "summary" | "classify" | "suggest";
  source: "ai" | "rules";
  provider: string;
  model: string;
  data_shared: "none" | "metadata" | "content";
  input_chars: number;
  output: Record<string, unknown>;
  validation: { valid?: boolean; issues?: string[]; note?: string };
  created_at: string;
}

export interface AIOverview {
  ai_mode: AIMode;
  provider: { configured: boolean; provider: string | null; model: string | null; message: string };
  server_allows_content: boolean;
  tasks: Record<"summary" | "classify" | "suggest", { ai: boolean; reason: string; rule_based_fallback: boolean; sends: string }>;
  results: AIResult[];
}

export interface AIPreview {
  task: string;
  allowed: boolean;
  reason: string;
  data_shared: string;
  system_prompt: string;
  user_prompt: string;
  characters: number;
  truncated: boolean;
}

export interface Member {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: Role;
  created_at: string;
}

export interface AuditEvent {
  id: string;
  action: string;
  actor: string | null;
  target_type: string;
  target_id: string;
  details: Record<string, unknown>;
  ip_address: string;
  created_at: string;
}

export interface Paged<T> {
  total: number;
  items: T[];
}
