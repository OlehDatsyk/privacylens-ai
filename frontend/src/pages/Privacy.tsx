import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, Plus, Trash2 } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { toast } from "sonner";
import { ErrorState, NoGuaranteeNote, Spinner, Table } from "@/components/common";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/overlay";
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle, Field, Input, PageHeader, Select, Textarea } from "@/components/ui/primitives";
import { api, errorMessage } from "@/lib/api";
import { useAuth, useWorkspace } from "@/lib/auth";
import { useDocumentTitle, useMeta } from "@/lib/hooks";
import type { AIMode, Recognizer, ReplacementStyle } from "@/lib/types";
import { cn, formatDate } from "@/lib/utils";

function useSaveWorkspace() {
  const { reload } = useAuth();
  const { path } = useWorkspace();
  return useMutation({
    mutationFn: (body: Record<string, unknown>) => api(path(""), { method: "PATCH", body }),
    onSuccess: async () => {
      await reload();
      toast.success("Privacy settings saved");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
}

const MODES: { mode: AIMode; title: string; text: string }[] = [
  { mode: "off", title: "Off (default)", text: "No document data is sent to any AI provider. Rule-based summaries only." },
  { mode: "metadata", title: "Metadata only", text: "Finding types, counts, confidence and review status may be sent. No values, previews, file names or document text." },
  { mode: "content", title: "Document content", text: "Finding values, surrounding context and placeholder-redacted document text may be sent when a member runs an AI task." },
];

function AICard({ admin }: { admin: boolean }) {
  const { workspace } = useWorkspace();
  const meta = useMeta();
  const save = useSaveWorkspace();
  const [mode, setMode] = useState<AIMode>(workspace.ai_mode);
  const [consent, setConsent] = useState(false);
  useEffect(() => setMode(workspace.ai_mode), [workspace.ai_mode]);
  const contentAllowed = meta.data?.ai.content_allowed ?? false;
  const changed = mode !== workspace.ai_mode;
  return (
    <Card>
      <CardHeader>
        <CardTitle>External AI</CardTitle>
        <CardDescription>
          {meta.data?.ai.message} AI is optional: detection and redaction never use it. AI providers process requests under their own terms and retention policies.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-2 md:grid-cols-3" role="radiogroup" aria-label="AI mode">
          {MODES.map((m) => {
            const disabled = !admin || (m.mode === "content" && !contentAllowed);
            return (
              <label
                key={m.mode}
                className={cn(
                  "cursor-pointer rounded-lg border p-3 text-sm",
                  mode === m.mode ? "border-accent bg-accent/5" : "border-border",
                  disabled && "cursor-not-allowed opacity-60",
                )}
              >
                <span className="flex items-center gap-2 font-medium">
                  <input type="radio" name="ai-mode" value={m.mode} checked={mode === m.mode} disabled={disabled} onChange={() => setMode(m.mode)} />
                  {m.title}
                </span>
                <span className="mt-1 block text-xs text-muted-foreground">{m.text}</span>
                {m.mode === "content" && !contentAllowed && <span className="mt-1 block text-xs text-warning">Disabled on this server (AI_ALLOW_DOCUMENT_CONTENT=false).</span>}
              </label>
            );
          })}
        </div>
        {workspace.ai_mode === "content" && workspace.ai_consent_at && (
          <p className="text-xs text-muted-foreground">Content mode was enabled with recorded consent on {formatDate(workspace.ai_consent_at)}.</p>
        )}
        {admin && changed && mode === "content" && (
          <Alert tone="warning" title="Data-sharing consent">
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-0.5 size-4" checked={consent} onChange={(e) => setConsent(e.target.checked)} />
              <span>{meta.data?.ai.consent_text}</span>
            </label>
          </Alert>
        )}
        {admin && (
          <Button
            onClick={() => save.mutate({ ai_mode: mode, ai_consent: mode === "content" ? consent : undefined })}
            disabled={!changed || (mode === "content" && !consent)}
            loading={save.isPending}
          >
            Save AI mode
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

function RetentionCard({ admin }: { admin: boolean }) {
  const { workspace } = useWorkspace();
  const save = useSaveWorkspace();
  const [days, setDays] = useState(String(workspace.retention_days));
  const [exportDays, setExportDays] = useState(String(workspace.export_retention_days));
  useEffect(() => {
    setDays(String(workspace.retention_days));
    setExportDays(String(workspace.export_retention_days));
  }, [workspace.retention_days, workspace.export_retention_days]);
  const valid = Number(days) >= 1 && Number(days) <= 3650 && Number(exportDays) >= 1 && Number(exportDays) <= 3650;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Retention</CardTitle>
        <CardDescription>
          Documents (with their findings and exports) and redacted exports are deleted automatically after these periods. Deletion destroys each file's encryption key;
          with file storage the file is also overwritten. Database backups made before deletion may still contain the encrypted data until they expire.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate({ retention_days: Number(days), export_retention_days: Number(exportDays) });
          }}
        >
          <Field label="Keep documents (days)" htmlFor="ret-docs" hint="Applies to existing documents too">
            <Input id="ret-docs" type="number" min={1} max={3650} value={days} onChange={(e) => setDays(e.target.value)} readOnly={!admin} className="w-36" />
          </Field>
          <Field label="Keep exports (days)" htmlFor="ret-exports" hint="Never longer than documents">
            <Input id="ret-exports" type="number" min={1} max={3650} value={exportDays} onChange={(e) => setExportDays(e.target.value)} readOnly={!admin} className="w-36" />
          </Field>
          {admin && (
            <Button type="submit" disabled={!valid} loading={save.isPending}>
              Save retention
            </Button>
          )}
        </form>
      </CardContent>
    </Card>
  );
}

function DetectionCard({ admin }: { admin: boolean }) {
  const { workspace } = useWorkspace();
  const meta = useMeta();
  const save = useSaveWorkspace();
  const [threshold, setThreshold] = useState(workspace.score_threshold);
  const [disabled, setDisabled] = useState<string[]>(workspace.disabled_entities);
  const [style, setStyle] = useState<ReplacementStyle>(workspace.replacement_style);
  useEffect(() => {
    setThreshold(workspace.score_threshold);
    setDisabled(workspace.disabled_entities);
    setStyle(workspace.replacement_style);
  }, [workspace.score_threshold, workspace.disabled_entities, workspace.replacement_style]);
  const toggle = (e: string) => setDisabled((d) => (d.includes(e) ? d.filter((x) => x !== e) : [...d, e]));
  const groups: Record<string, { entity_type: string; label: string }[]> = {};
  for (const e of meta.data?.entities ?? []) (groups[e.category] ??= []).push(e);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Detection</CardTitle>
        <CardDescription>
          Engine: {meta.data?.detection.mode ?? "—"}
          {meta.data?.detection.model ? ` (${meta.data.detection.model})` : ""}. Changes apply to the next scan; rescan a document to use them.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <Field
          label={`Minimum confidence: ${Math.round(threshold * 100)}%`}
          htmlFor="threshold"
          hint="Lower finds more (and more false positives); higher misses more. Checksum-validated numbers score high either way."
        >
          <input
            id="threshold"
            type="range"
            min={0.1}
            max={0.95}
            step={0.05}
            value={threshold}
            disabled={!admin}
            onChange={(e) => setThreshold(Number(e.target.value))}
            className="w-full max-w-md accent-[color:var(--accent)]"
          />
        </Field>
        <div>
          <p className="mb-2 text-sm font-medium text-foreground/80">Detected types</p>
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {Object.entries(groups).map(([cat, list]) => (
              <fieldset key={cat}>
                <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{meta.data?.categories[cat] ?? cat}</legend>
                {list.map((e) => (
                  <label key={e.entity_type} className="flex items-center gap-2 py-0.5 text-sm">
                    <input type="checkbox" className="size-4" checked={!disabled.includes(e.entity_type)} disabled={!admin} onChange={() => toggle(e.entity_type)} />
                    {e.label}
                  </label>
                ))}
              </fieldset>
            ))}
          </div>
        </div>
        <Field label="Default replacement text" htmlFor="style">
          <Select id="style" value={style} onChange={(e) => setStyle(e.target.value as ReplacementStyle)} disabled={!admin} className="max-w-sm">
            <option value="label">Type label, e.g. [EMAIL_ADDRESS]</option>
            <option value="redacted">[REDACTED]</option>
            <option value="mask">█████</option>
          </Select>
        </Field>
        {admin && (
          <Button onClick={() => save.mutate({ score_threshold: threshold, disabled_entities: disabled, replacement_style: style })} loading={save.isPending}>
            Save detection settings
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

function RecognizersCard({ admin }: { admin: boolean }) {
  const { id, path, can } = useWorkspace();
  const meta = useMeta();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["ws", id, "recognizers"], queryFn: () => api<Recognizer[]>(path("/recognizers")) });
  const [name, setName] = useState("");
  const [entity, setEntity] = useState("");
  const [pattern, setPattern] = useState("");
  const [score, setScore] = useState("0.7");
  const [category, setCategory] = useState("custom");
  const [sample, setSample] = useState("");
  const [matches, setMatches] = useState<string[] | null>(null);
  const [deleting, setDeleting] = useState<Recognizer | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["ws", id, "recognizers"] });
  const create = useMutation({
    mutationFn: () => api(path("/recognizers"), { body: { name, entity_type: entity, pattern, score: Number(score), category } }),
    onSuccess: () => {
      refresh();
      setName("");
      setEntity("");
      setPattern("");
      setMatches(null);
      toast.success("Custom pattern added. Rescan documents to apply it.");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const test = useMutation({
    mutationFn: () => api<{ matches: { text: string }[] }>(path("/recognizers/test"), { body: { pattern, sample } }),
    onSuccess: (r) => setMatches(r.matches.map((m) => m.text)),
    onError: (e) => {
      setMatches(null);
      toast.error(errorMessage(e));
    },
  });
  const patch = useMutation({
    mutationFn: ({ r, enabled }: { r: Recognizer; enabled: boolean }) => api(path(`/recognizers/${r.id}`), { method: "PATCH", body: { enabled } }),
    onSuccess: refresh,
    onError: (e) => toast.error(errorMessage(e)),
  });
  const remove = useMutation({
    mutationFn: (r: Recognizer) => api(path(`/recognizers/${r.id}`), { method: "DELETE" }),
    onSuccess: () => {
      setDeleting(null);
      refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate();
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>Custom patterns</CardTitle>
        <CardDescription>
          Regular expressions for your own identifiers (employee IDs, case numbers, internal codes). Patterns run in the isolated parser process with a time limit; nested
          repeats and back-references are refused because they can be very slow.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {list.isLoading ? (
          <Spinner />
        ) : list.isError ? (
          <ErrorState error={list.error} />
        ) : (list.data ?? []).length === 0 ? (
          <p className="text-sm text-muted-foreground">No custom patterns.</p>
        ) : (
          <Table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Pattern</th>
                <th>Score</th>
                <th>Enabled</th>
                <th className="sr-only">Actions</th>
              </tr>
            </thead>
            <tbody>
              {list.data!.map((r) => (
                <tr key={r.id}>
                  <td className="font-medium">{r.name}</td>
                  <td>
                    <Badge>{r.entity_type}</Badge>
                  </td>
                  <td className="max-w-xs break-all font-mono text-xs">{r.pattern}</td>
                  <td className="tabular-nums">{Math.round(r.score * 100)}%</td>
                  <td>
                    <input
                      type="checkbox"
                      className="size-4"
                      checked={r.enabled}
                      disabled={!admin}
                      onChange={(e) => patch.mutate({ r, enabled: e.target.checked })}
                      aria-label={`Enable ${r.name}`}
                    />
                  </td>
                  <td className="text-right">
                    {admin && (
                      <Button size="sm" variant="ghost" onClick={() => setDeleting(r)} aria-label={`Delete ${r.name}`}>
                        <Trash2 />
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
        {can("member") && (
          <form onSubmit={submit} className="space-y-3 rounded-lg border border-border p-4">
            <div className="grid gap-3 md:grid-cols-2">
              <Field label="Name" htmlFor="rec-name">
                <Input id="rec-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} placeholder="Employee ID" />
              </Field>
              <Field label="Entity type" htmlFor="rec-entity" hint="UPPER_SNAKE_CASE, not a built-in type">
                <Input
                  id="rec-entity"
                  value={entity}
                  onChange={(e) => setEntity(e.target.value.toUpperCase().replace(/[^A-Z0-9_]/g, ""))}
                  maxLength={40}
                  placeholder="EMPLOYEE_ID"
                />
              </Field>
              <Field label="Regular expression (Python syntax)" htmlFor="rec-pattern" className="md:col-span-2">
                <Input id="rec-pattern" value={pattern} onChange={(e) => setPattern(e.target.value)} maxLength={500} placeholder="\bEMP-\d{6}\b" className="font-mono" />
              </Field>
              <Field label="Score" htmlFor="rec-score">
                <Select id="rec-score" value={score} onChange={(e) => setScore(e.target.value)}>
                  <option value="0.5">50% (review)</option>
                  <option value="0.7">70%</option>
                  <option value="0.85">85% (recommended for redaction)</option>
                  <option value="1">100%</option>
                </Select>
              </Field>
              <Field label="Category" htmlFor="rec-category">
                <Select id="rec-category" value={category} onChange={(e) => setCategory(e.target.value)}>
                  {Object.entries(meta.data?.categories ?? { custom: "Custom" }).map(([k, label]) => (
                    <option key={k} value={k}>
                      {label}
                    </option>
                  ))}
                </Select>
              </Field>
            </div>
            <Field label="Try it on sample text (synthetic, not stored)" htmlFor="rec-sample">
              <Textarea id="rec-sample" value={sample} onChange={(e) => setSample(e.target.value)} rows={2} maxLength={5000} placeholder="Approved by EMP-004211" />
            </Field>
            {matches && (
              <p className="text-sm">
                {matches.length === 0 ? "No matches." : `${matches.length} match${matches.length === 1 ? "" : "es"}: `}
                {matches.slice(0, 10).map((m, i) => (
                  <code key={i} className="mr-1 rounded bg-muted px-1">
                    {m}
                  </code>
                ))}
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" onClick={() => test.mutate()} disabled={!pattern || !sample} loading={test.isPending}>
                <FlaskConical /> Test pattern
              </Button>
              {admin && (
                <Button type="submit" disabled={!name || entity.length < 3 || !pattern} loading={create.isPending}>
                  <Plus /> Add pattern
                </Button>
              )}
            </div>
            {!admin && <p className="text-xs text-muted-foreground">Only admins can add patterns.</p>}
          </form>
        )}
      </CardContent>
      <ConfirmDialog
        open={Boolean(deleting)}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete pattern “${deleting?.name}”?`}
        description="Existing findings stay; future scans no longer use this pattern."
        onConfirm={() => deleting && remove.mutate(deleting)}
        loading={remove.isPending}
      />
    </Card>
  );
}

export default function Privacy() {
  useDocumentTitle("Privacy settings");
  const { can } = useWorkspace();
  const meta = useMeta();
  const admin = can("admin");
  return (
    <>
      <PageHeader title="Privacy settings" description="How this workspace detects, shares, keeps and deletes data. Only admins can change these settings." />
      {!admin && (
        <Alert tone="info" className="mb-6">
          You can view these settings. Ask a workspace admin to change them.
        </Alert>
      )}
      <div className="space-y-6">
        <AICard admin={admin} />
        <RetentionCard admin={admin} />
        <DetectionCard admin={admin} />
        <RecognizersCard admin={admin} />
        <Card>
          <CardHeader>
            <CardTitle>How data is protected on this server</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <ul className="list-disc space-y-1 pl-5">
              {(meta.data?.privacy ?? []).map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
            <p className="text-xs text-muted-foreground">
              Storage: {meta.data?.storage.backend} ({meta.data?.storage.encryption}). Malware scanner: {meta.data?.malware_scanner}. Parser isolation:{" "}
              {meta.data?.parser_isolation}. Encryption at rest is not end-to-end encryption: the server decrypts documents to process them.
            </p>
            <NoGuaranteeNote />
          </CardContent>
        </Card>
      </div>
    </>
  );
}
