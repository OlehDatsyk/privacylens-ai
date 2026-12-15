import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Check, CopyCheck, Eye, EyeOff, Pencil, Plus, RotateCcw, ShieldOff, X } from "lucide-react";
import { type FormEvent, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { CategoryBadge, ConfidenceMeter, ErrorState, FindingStatusBadge, Pagination, Spinner, Table } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent } from "@/components/ui/overlay";
import { Alert, Badge, Card, EmptyState, Field, Input, Select } from "@/components/ui/primitives";
import { api, errorMessage } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import { qs, useMeta } from "@/lib/hooks";
import type { DocumentItem, Finding, FindingList, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const LIMIT = 100;
type BulkAction = "confirm" | "reject" | "ignore" | "reset";

export function useFindingActions(doc: DocumentItem) {
  const { id, path } = useWorkspace();
  const qc = useQueryClient();
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["ws", id, "findings", doc.id] });
    qc.invalidateQueries({ queryKey: ["ws", id, "document", doc.id] });
    qc.invalidateQueries({ queryKey: ["ws", id, "content", doc.id] });
  };
  const bulk = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<{ updated: number }>(path(`/documents/${doc.id}/findings/bulk`), { body }),
    onSuccess: (r) => {
      invalidate();
      toast.success(`${r.updated} finding${r.updated === 1 ? "" : "s"} updated`);
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const update = useMutation({
    mutationFn: ({ finding, body }: { finding: Finding; body: Record<string, unknown> }) =>
      api<Finding>(path(`/documents/${doc.id}/findings/${finding.id}`), { method: "PATCH", body }),
    onSuccess: invalidate,
    onError: (e) => toast.error(errorMessage(e)),
  });
  const add = useMutation({
    mutationFn: (body: { text: string; entity_type: string; replacement?: string | null }) => api<Finding>(path(`/documents/${doc.id}/findings`), { body }),
    onSuccess: () => {
      invalidate();
      toast.success("Added and confirmed: every occurrence will be redacted");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  return { bulk, update, add, invalidate };
}

export function ManualAddForm({ doc, initialText = "", onDone }: { doc: DocumentItem; initialText?: string; onDone?: () => void }) {
  const { add } = useFindingActions(doc);
  const [text, setText] = useState(initialText);
  const [type, setType] = useState("MANUAL_REDACTION");
  const [replacement, setReplacement] = useState("");
  useEffect(() => setText(initialText), [initialText]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate(
      { text, entity_type: type, replacement: replacement || null },
      {
        onSuccess: () => {
          setText("");
          setReplacement("");
          onDone?.();
        },
      },
    );
  };
  return (
    <form onSubmit={submit} className="grid gap-3 sm:grid-cols-[2fr_1fr_1fr_auto] sm:items-end">
      <Field label="Text the detectors missed" htmlFor="manual-text" hint="Exact text from the document; every occurrence is redacted.">
        <Input id="manual-text" value={text} onChange={(e) => setText(e.target.value)} minLength={2} maxLength={500} required />
      </Field>
      <Field label="Type" htmlFor="manual-type" hint="UPPER_SNAKE_CASE">
        <Input id="manual-type" value={type} onChange={(e) => setType(e.target.value.toUpperCase().replace(/[^A-Z0-9_]/g, ""))} maxLength={40} required />
      </Field>
      <Field label="Replacement (optional)" htmlFor="manual-replacement">
        <Input id="manual-replacement" value={replacement} onChange={(e) => setReplacement(e.target.value)} maxLength={80} placeholder={`[${type}]`} />
      </Field>
      <Button type="submit" loading={add.isPending} disabled={text.trim().length < 2 || type.length < 3}>
        <Plus /> Add
      </Button>
    </form>
  );
}

function EditDialog({ doc, finding, value, onClose }: { doc: DocumentItem; finding: Finding; value?: string; onClose: () => void }) {
  const meta = useMeta();
  const { update, bulk } = useFindingActions(doc);
  const [replacement, setReplacement] = useState(finding.replacement ?? "");
  const [entity, setEntity] = useState(finding.entity_type);
  const [text, setText] = useState(value ?? "");
  const [status, setStatus] = useState<FindingStatus>(finding.status);
  const types = useMemo(() => {
    const list = (meta.data?.entities ?? []).map((e) => e.entity_type);
    return list.includes(finding.entity_type) ? list : [finding.entity_type, ...list];
  }, [meta.data, finding.entity_type]);
  const save = (e: FormEvent) => {
    e.preventDefault();
    const body: Record<string, unknown> = { replacement: replacement.trim() || null, entity_type: entity, status };
    if (value !== undefined && text.trim() && text !== value) body.text = text;
    update.mutate({ finding, body }, { onSuccess: onClose });
  };
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent title="Edit finding" description={`${finding.entity_label} · ${finding.location_label}`}>
        <form onSubmit={save} className="space-y-4">
          {value !== undefined ? (
            <Field label="Detected text" htmlFor="edit-text" hint="Widen or narrow the selection. The edited text is redacted wherever it occurs.">
              <Input id="edit-text" value={text} onChange={(e) => setText(e.target.value)} maxLength={500} />
            </Field>
          ) : (
            <p className="text-sm text-muted-foreground">Reveal values to edit the detected text itself.</p>
          )}
          <Field label="Type" htmlFor="edit-type">
            <Select id="edit-type" value={entity} onChange={(e) => setEntity(e.target.value)}>
              {types.map((t) => (
                <option key={t} value={t}>
                  {meta.data?.entities.find((e) => e.entity_type === t)?.label ?? t}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Replacement text" htmlFor="edit-replacement" hint="Leave empty to use the workspace replacement style. Must not contain the value.">
            <Input id="edit-replacement" value={replacement} onChange={(e) => setReplacement(e.target.value)} maxLength={80} placeholder={`[${entity}]`} />
          </Field>
          <Field label="Decision" htmlFor="edit-status">
            <Select id="edit-status" value={status} onChange={(e) => setStatus(e.target.value as FindingStatus)}>
              <option value="pending">Pending review</option>
              <option value="confirmed">Redact (confirm)</option>
              <option value="rejected">Not sensitive (reject)</option>
              <option value="ignored">Keep on purpose (ignore)</option>
            </Select>
          </Field>
          <div className="flex flex-wrap justify-between gap-2">
            <Button
              type="button"
              variant="outline"
              onClick={() => bulk.mutate({ action: status === "pending" ? "reset" : status === "confirmed" ? "confirm" : status === "rejected" ? "reject" : "ignore", same_value_as: finding.id }, { onSuccess: onClose })}
              loading={bulk.isPending}
              title="Apply the selected decision to every finding with the same value in this document"
            >
              <CopyCheck /> Apply decision to same value
            </Button>
            <Button type="submit" loading={update.isPending}>
              Save
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function FindingsPanel({ doc, onShowInPreview }: { doc: DocumentItem; onShowInPreview?: (f: Finding) => void }) {
  const { id, path, can } = useWorkspace();
  const meta = useMeta();
  const member = can("member");
  const [status, setStatus] = useState("");
  const [category, setCategory] = useState("");
  const [entity, setEntity] = useState("");
  const [minConfidence, setMinConfidence] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [revealed, setRevealed] = useState<Record<string, { value: string; context: string }>>({});
  const [editing, setEditing] = useState<Finding | null>(null);
  const { bulk, update } = useFindingActions(doc);

  const findings = useQuery({
    queryKey: ["ws", id, "findings", doc.id, doc.latest_scan_id, status, category, entity, minConfidence, offset],
    queryFn: () =>
      api<FindingList>(path(`/documents/${doc.id}/findings${qs({ status, category, entity_type: entity, min_confidence: minConfidence, limit: LIMIT, offset })}`)),
    placeholderData: (prev) => prev,
    enabled: Boolean(doc.latest_scan_id),
  });
  const reveal = useMutation({
    mutationFn: (ids: string[]) => api<Finding[]>(path(`/documents/${doc.id}/findings/reveal`), { body: { ids } }),
    onSuccess: (rows) => setRevealed((r) => ({ ...r, ...Object.fromEntries(rows.map((f) => [f.id, { value: f.value ?? "", context: f.context ?? "" }])) })),
    onError: (e) => toast.error(errorMessage(e)),
  });

  const items = findings.data?.items ?? [];
  const pageIds = items.map((f) => f.id);
  const allSelected = pageIds.length > 0 && pageIds.every((i) => selected.has(i));
  const anyRevealed = pageIds.some((i) => revealed[i]);
  const summary = findings.data?.summary;
  const pending = summary?.by_status?.pending ?? 0;

  const toggle = (fid: string) =>
    setSelected((s) => {
      const next = new Set(s);
      if (next.has(fid)) next.delete(fid);
      else next.add(fid);
      return next;
    });
  const runBulk = (action: BulkAction, extra: Record<string, unknown> = {}) =>
    bulk.mutate({ action, ...extra }, { onSuccess: () => setSelected(new Set()) });
  const decide = (f: Finding, s: FindingStatus) => update.mutate({ finding: f, body: { status: s } });

  if (!doc.latest_scan_id) return <EmptyState title="Not scanned yet" description="Findings appear here when the scan finishes." />;
  if (findings.isLoading) return <Spinner />;
  if (findings.isError) return <ErrorState error={findings.error} retry={findings.refetch} />;

  const entityOptions = Object.keys(summary?.by_entity ?? {}).sort();
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2 text-sm">
        {(["pending", "confirmed", "rejected", "ignored"] as FindingStatus[]).map((s) => (
          <button
            key={s}
            onClick={() => {
              setStatus(status === s ? "" : s);
              setOffset(0);
            }}
            className={cn("rounded-full ring-offset-2 transition", status === s && "ring-2 ring-accent")}
            aria-pressed={status === s}
          >
            <FindingStatusBadge status={s} />
            <span className="sr-only">filter</span>
            <span className="ml-1 tabular-nums text-muted-foreground">{summary?.by_status?.[s] ?? 0}</span>
          </button>
        ))}
      </div>

      {member && pending > 0 && (
        <Alert tone="info">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>
              {pending} finding{pending === 1 ? "" : "s"} still need a decision. Nothing is redacted until you confirm it.
            </span>
            <span className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => runBulk("confirm", { status: "pending", recommended_action: "redact" })} loading={bulk.isPending}>
                Confirm recommended
              </Button>
              <Button size="sm" onClick={() => runBulk("confirm", { status: "pending" })} loading={bulk.isPending}>
                Confirm all pending
              </Button>
            </span>
          </div>
        </Alert>
      )}

      <Card className="p-4">
        <div className="mb-3 flex flex-wrap items-end gap-2">
          <Select value={category} onChange={(e) => (setCategory(e.target.value), setOffset(0))} className="w-44" aria-label="Category">
            <option value="">All categories</option>
            {Object.entries(meta.data?.categories ?? {}).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </Select>
          <Select value={entity} onChange={(e) => (setEntity(e.target.value), setOffset(0))} className="w-52" aria-label="Type">
            <option value="">All types</option>
            {entityOptions.map((t) => (
              <option key={t} value={t}>
                {meta.data?.entities.find((e) => e.entity_type === t)?.label ?? t} ({summary?.by_entity?.[t]})
              </option>
            ))}
          </Select>
          <Select value={minConfidence} onChange={(e) => (setMinConfidence(e.target.value), setOffset(0))} className="w-44" aria-label="Minimum confidence">
            <option value="">Any confidence</option>
            <option value="0.5">≥ 50%</option>
            <option value="0.7">≥ 70%</option>
            <option value="0.85">≥ 85%</option>
          </Select>
          <div className="ml-auto flex gap-2">
            {member && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => (anyRevealed ? setRevealed({}) : reveal.mutate(pageIds.slice(0, 200)))}
                loading={reveal.isPending}
                title="Showing values is recorded in the audit log"
              >
                {anyRevealed ? <EyeOff /> : <Eye />} {anyRevealed ? "Hide values" : "Show values"}
              </Button>
            )}
          </div>
        </div>

        {member && selected.size > 0 && (
          <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-accent/30 bg-accent/5 px-3 py-2 text-sm" role="toolbar" aria-label="Bulk actions">
            <span className="font-medium">{selected.size} selected</span>
            <Button size="sm" onClick={() => runBulk("confirm", { ids: [...selected] })} loading={bulk.isPending}>
              <Check /> Redact
            </Button>
            <Button size="sm" variant="outline" onClick={() => runBulk("reject", { ids: [...selected] })}>
              <X /> Not sensitive
            </Button>
            <Button size="sm" variant="outline" onClick={() => runBulk("ignore", { ids: [...selected] })}>
              <ShieldOff /> Keep
            </Button>
            <Button size="sm" variant="ghost" onClick={() => runBulk("reset", { ids: [...selected] })}>
              <RotateCcw /> Reset
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              Clear selection
            </Button>
          </div>
        )}

        {items.length === 0 ? (
          <EmptyState
            title={status || category || entity || minConfidence ? "No findings match these filters" : "No sensitive information was detected"}
            description="Automated detection can miss things. Check the preview and add anything that was missed."
          />
        ) : (
          <Table>
            <thead>
              <tr>
                {member && (
                  <th className="w-8">
                    <input
                      type="checkbox"
                      className="size-4"
                      checked={allSelected}
                      onChange={() => setSelected(allSelected ? new Set() : new Set(pageIds))}
                      aria-label="Select all on this page"
                    />
                  </th>
                )}
                <th>Type</th>
                <th>Value</th>
                <th>Confidence</th>
                <th className="hidden lg:table-cell">Where</th>
                <th>Decision</th>
                <th className="sr-only">Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((f) => {
                const shown = revealed[f.id];
                return (
                  <tr key={f.id} className={cn(selected.has(f.id) && "bg-accent/5")}>
                    {member && (
                      <td>
                        <input type="checkbox" className="size-4" checked={selected.has(f.id)} onChange={() => toggle(f.id)} aria-label={`Select ${f.entity_label} finding`} />
                      </td>
                    )}
                    <td className="min-w-40">
                      <div className="font-medium">{f.entity_label}</div>
                      <div className="mt-0.5 flex flex-wrap gap-1">
                        <CategoryBadge category={f.category} label={meta.data?.categories[f.category]} />
                        {f.recommended_action === "redact" && f.status === "pending" && <Badge tone="red">Recommended</Badge>}
                        {f.location.removed_on_export && <Badge title="This part (metadata, comments...) is removed from exports entirely">Removed on export</Badge>}
                      </div>
                    </td>
                    <td className="max-w-md">
                      {shown ? (
                        <>
                          <code className="break-all rounded bg-danger/10 px-1 py-0.5 text-xs text-foreground">{shown.value}</code>
                          <div className="mt-1 line-clamp-2 break-all text-xs text-muted-foreground">{shown.context.replace(/[⟦⟧]/g, "")}</div>
                        </>
                      ) : (
                        <code className="text-xs text-muted-foreground">{f.masked_preview}</code>
                      )}
                      {f.replacement && <div className="mt-1 text-xs">→ {f.replacement}</div>}
                      <div className="mt-1 text-xs text-muted-foreground" title={f.explanation}>
                        {meta.data?.methods[f.method] ?? f.method}
                      </div>
                      {f.ai_assessment?.verdict && (
                        <div className="mt-1 flex items-center gap-1 text-xs text-warning" title={f.ai_assessment.reason}>
                          <Bot className="size-3" aria-hidden /> AI suggests: {f.ai_assessment.verdict.replace("_", " ")} — {f.ai_assessment.reason}
                        </div>
                      )}
                    </td>
                    <td>
                      <ConfidenceMeter value={f.confidence} />
                    </td>
                    <td className="hidden text-xs text-muted-foreground lg:table-cell">
                      {onShowInPreview && f.segment ? (
                        <button className="text-left hover:text-accent hover:underline" onClick={() => onShowInPreview(f)}>
                          {f.location_label}
                        </button>
                      ) : (
                        f.location_label
                      )}
                    </td>
                    <td>
                      <FindingStatusBadge status={f.status} />
                    </td>
                    <td className="whitespace-nowrap text-right">
                      {member && (
                        <span className="inline-flex gap-0.5">
                          <Button size="sm" variant={f.status === "confirmed" ? "default" : "ghost"} onClick={() => decide(f, "confirmed")} aria-label="Redact" title="Redact">
                            <Check />
                          </Button>
                          <Button size="sm" variant={f.status === "rejected" ? "secondary" : "ghost"} onClick={() => decide(f, "rejected")} aria-label="Not sensitive" title="Not sensitive">
                            <X />
                          </Button>
                          <Button size="sm" variant={f.status === "ignored" ? "secondary" : "ghost"} onClick={() => decide(f, "ignored")} aria-label="Keep on purpose" title="Keep on purpose">
                            <ShieldOff />
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => setEditing(f)} aria-label="Edit" title="Edit">
                            <Pencil />
                          </Button>
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
        <Pagination total={findings.data?.total ?? 0} limit={LIMIT} offset={offset} onChange={setOffset} />
      </Card>

      {member && (
        <Card className="p-4">
          <h3 className="mb-3 text-sm font-semibold">Add a missed item</h3>
          <ManualAddForm doc={doc} />
        </Card>
      )}
      {editing && <EditDialog doc={doc} finding={editing} value={revealed[editing.id]?.value} onClose={() => setEditing(null)} />}
    </div>
  );
}
