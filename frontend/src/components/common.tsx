import { Bot, ChevronLeft, ChevronRight, CircleAlert, CircleCheck, CircleDashed, Clock, EyeOff, FileText, Loader2, ShieldCheck, Wand2, XCircle } from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Alert, Badge, Card } from "@/components/ui/primitives";
import { ApiError, errorMessage } from "@/lib/api";
import type { DocumentStatus, ExportStatus, FindingStatus, Format, ScanStatus } from "@/lib/types";
import { cn, formatNumber } from "@/lib/utils";

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  const notFound = error instanceof ApiError && error.status === 404;
  return (
    <Alert tone="error" title={notFound ? "Not found" : "Could not load this"}>
      <p>{errorMessage(error)}</p>
      {retry && !notFound && (
        <button className="mt-2 text-sm font-medium underline" onClick={retry}>
          Try again
        </button>
      )}
    </Alert>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground" role="status" aria-label={label}>
      <Loader2 className="size-5 animate-spin" aria-hidden />
    </div>
  );
}

export function Stat({ label, value, hint, className }: { label: string; value: ReactNode; hint?: ReactNode; className?: string }) {
  return (
    <Card className={cn("p-4", className)}>
      <div className="text-sm text-muted-foreground">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums text-foreground">{value}</div>
      {hint && <div className="mt-1 text-xs text-muted-foreground">{hint}</div>}
    </Card>
  );
}

export function Pagination({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (offset: number) => void }) {
  if (total <= limit && offset === 0) return null;
  return (
    <div className="flex items-center justify-between gap-2 pt-3 text-sm text-muted-foreground">
      <span className="tabular-nums">
        {formatNumber(Math.min(offset + 1, total))}–{formatNumber(Math.min(offset + limit, total))} of {formatNumber(total)}
      </span>
      <div className="flex gap-1">
        <Button variant="outline" size="sm" disabled={offset <= 0} onClick={() => onChange(Math.max(0, offset - limit))} aria-label="Previous page">
          <ChevronLeft />
        </Button>
        <Button variant="outline" size="sm" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)} aria-label="Next page">
          <ChevronRight />
        </Button>
      </div>
    </div>
  );
}

type Tone = "green" | "red" | "amber" | "neutral" | "blue" | "indigo";

const DOC_STATUS: Record<DocumentStatus, { tone: Tone; label: string; icon: typeof CircleCheck }> = {
  uploaded: { tone: "neutral", label: "Uploaded", icon: CircleDashed },
  scanning: { tone: "blue", label: "Scanning", icon: Loader2 },
  scanned: { tone: "green", label: "Scanned", icon: CircleCheck },
  failed: { tone: "red", label: "Failed", icon: XCircle },
};

export function DocumentStatusBadge({ status }: { status: DocumentStatus }) {
  const s = DOC_STATUS[status] ?? DOC_STATUS.uploaded;
  return (
    <Badge tone={s.tone}>
      <s.icon className={cn(status === "scanning" && "animate-spin")} aria-hidden /> {s.label}
    </Badge>
  );
}

const SCAN_LABEL: Record<ScanStatus, string> = {
  queued: "Queued",
  extracting: "Extracting text",
  detecting: "Detecting sensitive information",
  completed: "Completed",
  failed: "Failed",
};

export function scanLabel(status: ScanStatus): string {
  return SCAN_LABEL[status] ?? status;
}

export function isRunningScan(status: ScanStatus | undefined | null): boolean {
  return status === "queued" || status === "extracting" || status === "detecting";
}

export function isRunningExport(status: ExportStatus | undefined | null): boolean {
  return status === "queued" || status === "redacting" || status === "verifying";
}

const FINDING_STATUS: Record<FindingStatus, { tone: Tone; label: string }> = {
  pending: { tone: "amber", label: "Pending review" },
  confirmed: { tone: "red", label: "Will be redacted" },
  rejected: { tone: "neutral", label: "Not sensitive" },
  ignored: { tone: "blue", label: "Kept on purpose" },
};

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const s = FINDING_STATUS[status];
  return <Badge tone={s.tone}>{s.label}</Badge>;
}

const EXPORT_STATUS: Record<ExportStatus, { tone: Tone; label: string; icon: typeof CircleCheck }> = {
  queued: { tone: "neutral", label: "Queued", icon: Clock },
  redacting: { tone: "blue", label: "Redacting", icon: Loader2 },
  verifying: { tone: "blue", label: "Verifying", icon: Loader2 },
  completed: { tone: "green", label: "Verified", icon: ShieldCheck },
  failed: { tone: "red", label: "Failed", icon: XCircle },
  expired: { tone: "neutral", label: "Expired", icon: EyeOff },
};

export function ExportStatusBadge({ status }: { status: ExportStatus }) {
  const s = EXPORT_STATUS[status] ?? EXPORT_STATUS.queued;
  return (
    <Badge tone={s.tone}>
      <s.icon className={cn(isRunningExport(status) && "animate-spin")} aria-hidden /> {s.label}
    </Badge>
  );
}

const CATEGORY_TONE: Record<string, Tone> = {
  secret: "red",
  financial: "red",
  identity: "amber",
  contact: "indigo",
  location: "blue",
  custom: "neutral",
};

export function CategoryBadge({ category, label }: { category: string; label?: string }) {
  return (
    <Badge tone={CATEGORY_TONE[category] ?? "neutral"} className="capitalize">
      {label ?? category}
    </Badge>
  );
}

export function ConfidenceMeter({ value }: { value: number }) {
  const pct = Math.round(value * 100);
  const tone = value >= 0.85 ? "bg-danger" : value >= 0.6 ? "bg-warning" : "bg-muted-foreground";
  return (
    <span className="inline-flex items-center gap-1.5 text-xs tabular-nums" title={`Detector confidence ${pct}% (a score, not a probability of being correct)`}>
      <span className="h-1.5 w-10 overflow-hidden rounded-full bg-muted" aria-hidden>
        <span className={cn("block h-full rounded-full", tone)} style={{ width: `${pct}%` }} />
      </span>
      {pct}%
    </span>
  );
}

export const FORMAT_LABEL: Record<Format, string> = { pdf: "PDF", docx: "Word", xlsx: "Excel", csv: "CSV", txt: "Text" };

export function FormatBadge({ format }: { format: Format }) {
  return (
    <Badge tone="neutral">
      <FileText aria-hidden /> {FORMAT_LABEL[format] ?? String(format).toUpperCase()}
    </Badge>
  );
}

/** Content produced by an AI model or by rules: a suggestion to review, never a decision. */
export function SourceLabel({ source, provider }: { source: "ai" | "rules" | string; provider?: string | null }) {
  return source === "ai" ? (
    <Badge tone="amber" title="Generated by an AI model and validated by PrivacyLens. It can still be wrong: you decide.">
      <Bot aria-hidden /> AI-generated{provider ? ` (${provider})` : ""}
    </Badge>
  ) : (
    <Badge tone="blue" title="Computed by rules from the scan results. No AI was used and nothing left the server.">
      <Wand2 aria-hidden /> Rule-based
    </Badge>
  );
}

export function Table({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("overflow-x-auto", className)}>
      <table className="w-full text-sm [&_td]:px-3 [&_td]:py-2 [&_th]:px-3 [&_th]:py-2 [&_th]:text-left [&_th]:text-xs [&_th]:font-medium [&_th]:text-muted-foreground [&_tbody_tr]:border-t [&_tbody_tr]:border-border">
        {children}
      </table>
    </div>
  );
}

export function NoGuaranteeNote({ className }: { className?: string }) {
  return (
    <p className={cn("flex items-start gap-1.5 text-xs text-muted-foreground", className)}>
      <CircleAlert className="mt-0.5 size-3.5 shrink-0" aria-hidden />
      Automated detection is not complete: it can miss information and flag harmless text. Review every document before sharing it. PrivacyLens does not by itself make a
      document compliant with any law or regulation.
    </p>
  );
}
