import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleCheck, Download, Eye, ShieldCheck, Trash2, XCircle } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { ErrorState, ExportStatusBadge, isRunningExport, NoGuaranteeNote, Spinner } from "@/components/common";
import { Button } from "@/components/ui/button";
import { ConfirmDialog, Dialog, DialogContent } from "@/components/ui/overlay";
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle, Field, Select } from "@/components/ui/primitives";
import { api, downloadFile, errorMessage } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import { useMeta } from "@/lib/hooks";
import type { ContentPage, DocumentItem, ExportItem, ReplacementStyle } from "@/lib/types";
import { bytes, formatDate } from "@/lib/utils";
import { SegmentsView } from "./PreviewPanel";

export function VerificationReport({ exp }: { exp: ExportItem }) {
  const v = exp.verification;
  if (!v.checks?.length) return null;
  return (
    <div className="mt-3 space-y-1.5">
      <p className="text-xs font-medium text-muted-foreground">
        Verification: {v.values_checked ?? 0} redacted value{v.values_checked === 1 ? "" : "s"} searched for in the exported file
      </p>
      <ul className="space-y-1 text-sm">
        {v.checks.map((c) => (
          <li key={c.name} className="flex items-start gap-2">
            {c.passed ? <CircleCheck className="mt-0.5 size-4 shrink-0 text-success" aria-label="passed" /> : <XCircle className="mt-0.5 size-4 shrink-0 text-danger" aria-label="failed" />}
            <span>
              {c.name}
              {c.detail && <span className="block text-xs text-muted-foreground">{c.detail}</span>}
            </span>
          </li>
        ))}
      </ul>
      {(v.leak_locations ?? []).length > 0 && (
        <Alert tone="error" title="Still recoverable in">
          <ul className="list-disc pl-5">
            {v.leak_locations!.map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        </Alert>
      )}
    </div>
  );
}

export function ExportPreviewDialog({ exp, onClose }: { exp: ExportItem; onClose: () => void }) {
  const { id, path } = useWorkspace();
  const content = useQuery({
    queryKey: ["ws", id, "export-content", exp.id],
    queryFn: () => api<ContentPage>(path(`/exports/${exp.id}/content?limit=2000`)),
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent title="Redacted copy" description="Text extracted again from the exported file: what a recipient can read." className="max-w-4xl">
        {content.isLoading ? <Spinner /> : content.isError ? <ErrorState error={content.error} /> : <SegmentsView segments={content.data!.segments} />}
      </DialogContent>
    </Dialog>
  );
}

export function ExportRow({ exp, showDocument = false }: { exp: ExportItem; showDocument?: boolean }) {
  const { id, path, can } = useWorkspace();
  const qc = useQueryClient();
  const [previewing, setPreviewing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [open, setOpen] = useState(exp.status === "failed");
  const download = useMutation({
    mutationFn: () => downloadFile(path(`/exports/${exp.id}/download`), exp.filename),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ws", id, "exports"] }),
    onError: (e) => toast.error(errorMessage(e)),
  });
  const remove = useMutation({
    mutationFn: () => api(path(`/exports/${exp.id}`), { method: "DELETE" }),
    onSuccess: () => {
      setDeleting(false);
      qc.invalidateQueries({ queryKey: ["ws", id, "exports"] });
      toast.success("Export deleted");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <li className="py-3">
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="truncate font-medium">{exp.filename}</span>
            <ExportStatusBadge status={exp.status} />
          </div>
          <div className="mt-0.5 text-xs text-muted-foreground">
            {showDocument && exp.document_filename ? `From ${exp.document_filename} · ` : ""}
            {formatDate(exp.created_at)} · {exp.findings_redacted} finding{exp.findings_redacted === 1 ? "" : "s"}, {exp.occurrences_redacted} occurrence
            {exp.occurrences_redacted === 1 ? "" : "s"} redacted
            {exp.size_bytes ? ` · ${bytes(exp.size_bytes)}` : ""} · downloaded {exp.download_count}×{exp.expires_at && exp.status === "completed" ? ` · deleted ${formatDate(exp.expires_at)}` : ""}
          </div>
        </div>
        <div className="flex gap-1">
          {exp.downloadable && (
            <>
              <Button size="sm" variant="outline" onClick={() => setPreviewing(true)}>
                <Eye /> Preview
              </Button>
              <Button size="sm" onClick={() => download.mutate()} loading={download.isPending}>
                <Download /> Download
              </Button>
            </>
          )}
          {exp.verification.checks?.length ? (
            <Button size="sm" variant="ghost" onClick={() => setOpen(!open)} aria-expanded={open}>
              <ShieldCheck /> Report
            </Button>
          ) : null}
          {can("member") && !isRunningExport(exp.status) && (
            <Button size="sm" variant="ghost" onClick={() => setDeleting(true)} aria-label="Delete export">
              <Trash2 />
            </Button>
          )}
        </div>
      </div>
      {exp.error_message && <Alert tone="error" className="mt-2">{exp.error_message}</Alert>}
      {exp.warnings.length > 0 && (
        <ul className="mt-2 space-y-0.5 text-xs text-warning">
          {exp.warnings.map((w) => (
            <li key={w}>⚠ {w}</li>
          ))}
        </ul>
      )}
      {open && <VerificationReport exp={exp} />}
      {previewing && <ExportPreviewDialog exp={exp} onClose={() => setPreviewing(false)} />}
      <ConfirmDialog
        open={deleting}
        onOpenChange={setDeleting}
        title="Delete this export?"
        description="The redacted file is deleted (its encryption key is destroyed). The original document is not affected."
        onConfirm={() => remove.mutate()}
        loading={remove.isPending}
      />
    </li>
  );
}

export function ExportPanel({ doc }: { doc: DocumentItem }) {
  const { id, path, can, workspace } = useWorkspace();
  const meta = useMeta();
  const qc = useQueryClient();
  const [style, setStyle] = useState<ReplacementStyle>(workspace.replacement_style);
  const [neutralize, setNeutralize] = useState(true);
  const [removeAuthors, setRemoveAuthors] = useState(true);
  const [allowPending, setAllowPending] = useState(false);
  const exports = useQuery({
    queryKey: ["ws", id, "exports", "document", doc.id],
    queryFn: () => api<ExportItem[]>(path(`/documents/${doc.id}/exports`)),
    refetchInterval: (q) => (q.state.data?.some((e) => isRunningExport(e.status)) ? 1500 : false),
  });
  const create = useMutation({
    mutationFn: () =>
      api<ExportItem>(path(`/documents/${doc.id}/exports`), {
        body: { style, neutralize_formulas: neutralize, remove_authors: removeAuthors, allow_pending: allowPending },
      }),
    onSuccess: (e) => {
      qc.invalidateQueries({ queryKey: ["ws", id, "exports"] });
      if (e.status === "failed") toast.error("Export failed verification and was discarded");
      else toast.success(e.status === "completed" ? "Redacted copy created and verified" : "Export started");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const counts = doc.finding_counts ?? {};
  const pending = counts.pending ?? 0;
  const confirmed = counts.confirmed ?? 0;
  const format = meta.data?.formats.find((f) => f.format === doc.format);
  const scanned = doc.latest_scan?.status === "completed" || doc.status === "scanned";

  return (
    <div className="grid gap-6 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <Card>
        <CardHeader>
          <CardTitle>Create a redacted copy</CardTitle>
          <CardDescription>{format?.redaction}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-2 text-sm">
            <Badge tone="red">{confirmed} confirmed</Badge>
            <Badge tone="amber">{pending} pending</Badge>
          </div>
          {pending > 0 && (
            <Alert tone="warning">
              {pending} finding{pending === 1 ? " is" : "s are"} still pending. Pending findings are <strong>not</strong> redacted. Review them first, or tick the box below to
              export anyway.
            </Alert>
          )}
          {can("member") ? (
            <form
              className="space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                create.mutate();
              }}
            >
              <Field label="Replacement text" htmlFor="export-style">
                <Select id="export-style" value={style} onChange={(e) => setStyle(e.target.value as ReplacementStyle)}>
                  <option value="label">Type label, e.g. [EMAIL_ADDRESS]</option>
                  <option value="redacted">[REDACTED]</option>
                  <option value="mask">█████</option>
                </Select>
              </Field>
              {(doc.format === "csv" || doc.format === "xlsx") && (
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-0.5 size-4" checked={neutralize} onChange={(e) => setNeutralize(e.target.checked)} />
                  <span>
                    Neutralise formulas
                    <span className="block text-xs text-muted-foreground">Cells starting with = + - @ get a leading apostrophe so spreadsheet apps do not run them.</span>
                  </span>
                </label>
              )}
              {(doc.format === "docx" || doc.format === "xlsx") && (
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-0.5 size-4" checked={removeAuthors} onChange={(e) => setRemoveAuthors(e.target.checked)} />
                  <span>
                    Anonymise comment and revision authors
                    <span className="block text-xs text-muted-foreground">Author names become “Author”. Document properties are always cleared.</span>
                  </span>
                </label>
              )}
              {pending > 0 && (
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-0.5 size-4" checked={allowPending} onChange={(e) => setAllowPending(e.target.checked)} />
                  <span>Export anyway and keep the {pending} pending finding{pending === 1 ? "" : "s"} unredacted</span>
                </label>
              )}
              <Button type="submit" loading={create.isPending} disabled={!scanned || (pending > 0 && !allowPending)}>
                <ShieldCheck /> Create and verify export
              </Button>
            </form>
          ) : (
            <Alert tone="info">Viewers can download existing exports but cannot create new ones.</Alert>
          )}
          {format && (
            <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer font-medium">Limitations for {format.label}</summary>
              <ul className="mt-2 list-disc space-y-1 pl-5">
                {format.limitations.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
            </details>
          )}
          <NoGuaranteeNote />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Exports of this document</CardTitle>
          <CardDescription>Each export is re-opened and searched for every redacted value before it can be downloaded.</CardDescription>
        </CardHeader>
        <CardContent>
          {exports.isLoading ? (
            <Spinner />
          ) : exports.isError ? (
            <ErrorState error={exports.error} />
          ) : (exports.data ?? []).length === 0 ? (
            <p className="text-sm text-muted-foreground">No exports yet.</p>
          ) : (
            <ul className="divide-y divide-border">
              {exports.data!.map((e) => (
                <ExportRow key={e.id} exp={e} />
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
