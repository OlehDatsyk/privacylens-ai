import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Eye, Lock, Play } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { ErrorState, SourceLabel, Spinner } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent } from "@/components/ui/overlay";
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/primitives";
import { api, errorMessage } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import type { AIOverview, AIPreview, AIResult, DocumentItem, Finding } from "@/lib/types";
import { formatDate } from "@/lib/utils";

type Task = "summary" | "classify" | "suggest";

const TASKS: { task: Task; title: string; text: string }[] = [
  {
    task: "summary",
    title: "Privacy risk summary",
    text: "A short risk assessment and recommendations. Uses finding metadata only (types, counts, confidence, review status). Without AI, a rule-based summary is produced and nothing leaves the server.",
  },
  {
    task: "classify",
    title: "Second opinion on uncertain findings",
    text: "For up to 25 pending, low-confidence findings, sends the value and a short context window (other detected values hidden) and gets a verdict. Advisory only: statuses never change.",
  },
  {
    task: "suggest",
    title: "Suggest missed items",
    text: "Sends the document text with every detected value replaced by a [TYPE] placeholder and asks for further text to redact. Suggestions must appear literally in the document and become pending findings.",
  },
];

function PreviewDialog({ preview, onClose }: { preview: AIPreview; onClose: () => void }) {
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent title="Exactly what would be sent" description={`${preview.characters.toLocaleString()} characters · data shared: ${preview.data_shared}`} className="max-w-3xl">
        {!preview.allowed && <Alert tone="info" className="mb-3">{preview.reason} Nothing would be sent.</Alert>}
        {preview.truncated && <Alert tone="warning" className="mb-3">The document is longer than the AI input limit; only the first part would be sent.</Alert>}
        <h3 className="text-xs font-semibold text-muted-foreground">Instructions (system prompt)</h3>
        <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">{preview.system_prompt}</pre>
        <h3 className="mt-3 text-xs font-semibold text-muted-foreground">Request</h3>
        <pre className="mt-1 max-h-96 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">{preview.user_prompt || "(nothing to send)"}</pre>
      </DialogContent>
    </Dialog>
  );
}

function ResultView({ result }: { result: AIResult }) {
  const out = result.output as Record<string, unknown>;
  return (
    <li className="py-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium capitalize">{result.task}</span>
        <SourceLabel source={result.source} provider={result.provider} />
        <Badge tone={result.data_shared === "none" ? "green" : result.data_shared === "metadata" ? "blue" : "amber"}>
          sent: {result.data_shared}
          {result.input_chars ? ` (${result.input_chars.toLocaleString()} chars)` : ""}
        </Badge>
        <span className="text-xs text-muted-foreground">{formatDate(result.created_at)}</span>
      </div>
      {result.task === "summary" && (
        <div className="mt-2 space-y-2">
          <p>
            <Badge tone={out.risk_level === "high" ? "red" : out.risk_level === "medium" ? "amber" : "green"} className="capitalize">
              {String(out.risk_level)} risk
            </Badge>{" "}
            {String(out.summary ?? "")}
          </p>
          {Array.isArray(out.key_risks) && out.key_risks.length > 0 && (
            <ul className="list-disc pl-5 text-muted-foreground">
              {(out.key_risks as { category: string; explanation: string }[]).map((r) => (
                <li key={r.category + r.explanation}>
                  <span className="font-medium capitalize text-foreground">{r.category}:</span> {r.explanation}
                </li>
              ))}
            </ul>
          )}
          {Array.isArray(out.recommendations) && (
            <ul className="space-y-1">
              {(out.recommendations as string[]).map((r) => (
                <li key={r}>→ {r}</li>
              ))}
            </ul>
          )}
        </div>
      )}
      {result.task === "classify" && <p className="mt-1 text-muted-foreground">{(out.items as unknown[] | undefined)?.length ?? 0} findings received an advisory verdict (shown in the review list).</p>}
      {result.task === "suggest" && (
        <p className="mt-1 text-muted-foreground">
          {(out.created_finding_ids as unknown[] | undefined)?.length ?? 0} new pending finding(s) added for review
          {out.truncated_input ? " (only the first part of the document was sent)" : ""}.
        </p>
      )}
      {result.validation.issues && result.validation.issues.length > 0 && (
        <p className="mt-1 text-xs text-warning">Validation removed invalid output: {result.validation.issues.join("; ")}.</p>
      )}
      {result.validation.note && <p className="mt-1 text-xs text-muted-foreground">{result.validation.note}</p>}
    </li>
  );
}

export function AIPanel({ doc }: { doc: DocumentItem }) {
  const { id, path, can } = useWorkspace();
  const qc = useQueryClient();
  const [preview, setPreview] = useState<AIPreview | null>(null);
  const overview = useQuery({ queryKey: ["ws", id, "ai", doc.id], queryFn: () => api<AIOverview>(path(`/documents/${doc.id}/ai`)) });
  const showPreview = useMutation({
    mutationFn: (task: Task) => api<AIPreview>(path(`/documents/${doc.id}/ai/preview?task=${task}`)),
    onSuccess: setPreview,
    onError: (e) => toast.error(errorMessage(e)),
  });
  const run = useMutation({
    mutationFn: (task: Task) => api<{ result: AIResult; created_findings: Finding[]; classified: number }>(path(`/documents/${doc.id}/ai/${task}`), { method: "POST" }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["ws", id, "ai", doc.id] });
      qc.invalidateQueries({ queryKey: ["ws", id, "findings", doc.id] });
      qc.invalidateQueries({ queryKey: ["ws", id, "document", doc.id] });
      toast.success(r.result.source === "rules" ? "Rule-based summary created (nothing was sent)" : "AI task finished");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  if (overview.isLoading) return <Spinner />;
  if (overview.isError) return <ErrorState error={overview.error} />;
  const o = overview.data!;
  return (
    <div className="space-y-6">
      <Alert tone={o.ai_mode === "content" ? "warning" : "info"} title={`AI mode: ${o.ai_mode}`}>
        {o.ai_mode === "off" && "External AI is switched off for this workspace. Only the rule-based summary is available, and nothing leaves the server."}
        {o.ai_mode === "metadata" && "Only finding metadata (types, counts, confidence) may be sent to the AI provider: no values, previews, file names or document text."}
        {o.ai_mode === "content" && "Document text may be sent to the external AI provider when you run a content task. Preview the request first."}{" "}
        {can("admin") && (
          <Link to="/app/privacy" className="underline">
            Change in Privacy settings
          </Link>
        )}
        <span className="mt-1 block text-xs">{o.provider.message}</span>
      </Alert>
      <div className="grid gap-4 lg:grid-cols-3">
        {TASKS.map(({ task, title, text }) => {
          const t = o.tasks[task];
          const usable = t.ai || t.rule_based_fallback;
          return (
            <Card key={task}>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  {t.ai ? <Bot className="size-4 text-warning" aria-hidden /> : <Lock className="size-4 text-muted-foreground" aria-hidden />} {title}
                </CardTitle>
                <CardDescription>{text}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <p className="text-xs">
                  <span className="font-medium">Sends:</span> {t.sends}
                  {!t.ai && t.reason && <span className="block text-muted-foreground">{t.reason}</span>}
                </p>
                {can("member") && (
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" variant="outline" onClick={() => showPreview.mutate(task)} loading={showPreview.isPending && showPreview.variables === task}>
                      <Eye /> Preview request
                    </Button>
                    <Button size="sm" onClick={() => run.mutate(task)} disabled={!usable} loading={run.isPending && run.variables === task}>
                      <Play /> {t.ai ? "Run with AI" : "Run rule-based"}
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>
          );
        })}
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Results</CardTitle>
          <CardDescription>AI output is advisory and can be wrong. It never confirms, rejects or redacts anything by itself. Stored results do not contain document values.</CardDescription>
        </CardHeader>
        <CardContent>
          {o.results.length === 0 ? (
            <p className="text-sm text-muted-foreground">No results yet.</p>
          ) : (
            <ul className="divide-y divide-border">
              {o.results.map((r) => (
                <ResultView key={r.id} result={r} />
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
      {preview && <PreviewDialog preview={preview} onClose={() => setPreview(null)} />}
    </div>
  );
}
