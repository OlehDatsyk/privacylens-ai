import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download, RefreshCw, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { toast } from "sonner";
import { DocumentStatusBadge, ErrorState, FormatBadge, isRunningScan, NoGuaranteeNote, scanLabel, Spinner, Table } from "@/components/common";
import { AIPanel } from "@/components/document/AIPanel";
import { ExportPanel } from "@/components/document/ExportPanel";
import { FindingsPanel } from "@/components/document/FindingsPanel";
import { PreviewPanel } from "@/components/document/PreviewPanel";
import { Button } from "@/components/ui/button";
import { ConfirmDialog, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/overlay";
import { Alert, Card, CardContent, CardHeader, CardTitle, PageHeader, Progress } from "@/components/ui/primitives";
import { api, downloadFile, errorMessage } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import { useDocumentTitle, useMeta } from "@/lib/hooks";
import type { DocumentItem, Scan } from "@/lib/types";
import { bytes, formatDate, humanize } from "@/lib/utils";

function ScanProgress({ scan }: { scan: Scan }) {
  return (
    <Card className="mb-6 p-5">
      <div className="mb-2 flex items-center justify-between text-sm">
        <span className="font-medium">{scanLabel(scan.status)}…</span>
        <span className="tabular-nums text-muted-foreground">{scan.progress}%</span>
      </div>
      <Progress value={scan.progress / 100} label="Scan progress" />
      <p className="mt-2 text-xs text-muted-foreground">The document is parsed in an isolated process on the server. You can leave this page; the scan continues.</p>
    </Card>
  );
}

function DetailsPanel({ doc }: { doc: DocumentItem }) {
  const { id, path } = useWorkspace();
  const meta = useMeta();
  const scans = useQuery({ queryKey: ["ws", id, "scans", doc.id], queryFn: () => api<Scan[]>(path(`/documents/${doc.id}/scans`)) });
  const format = meta.data?.formats.find((f) => f.format === doc.format);
  const props = Object.entries(doc.properties ?? {}).filter(([, v]) => v !== null && v !== "" && typeof v !== "object");
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>File</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-[10rem_1fr] gap-x-3 gap-y-1.5 text-sm">
            <dt className="text-muted-foreground">Size</dt>
            <dd>{bytes(doc.size_bytes)}</dd>
            <dt className="text-muted-foreground">SHA-256</dt>
            <dd className="break-all font-mono text-xs">{doc.sha256}</dd>
            <dt className="text-muted-foreground">Uploaded</dt>
            <dd>{formatDate(doc.created_at)}</dd>
            <dt className="text-muted-foreground">Deleted automatically</dt>
            <dd>{formatDate(doc.expires_at)}</dd>
            <dt className="text-muted-foreground">Malware scan</dt>
            <dd>{humanize(doc.malware_scan)}</dd>
            {props.map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-muted-foreground">{humanize(k)}</dt>
                <dd>{String(v)}</dd>
              </div>
            ))}
          </dl>
          {doc.warnings.length > 0 && (
            <Alert tone="warning" title="Warnings" className="mt-4">
              <ul className="list-disc pl-5">
                {doc.warnings.map((w) => (
                  <li key={w}>{w}</li>
                ))}
              </ul>
            </Alert>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Scans</CardTitle>
        </CardHeader>
        <CardContent>
          {scans.isLoading ? (
            <Spinner />
          ) : (
            <Table>
              <thead>
                <tr>
                  <th>When</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Engine</th>
                </tr>
              </thead>
              <tbody>
                {(scans.data ?? []).map((s) => (
                  <tr key={s.id}>
                    <td className="text-xs">{formatDate(s.created_at)}</td>
                    <td className="text-xs">{scanLabel(s.status)}</td>
                    <td className="tabular-nums">{s.stats.findings ?? "—"}</td>
                    <td className="text-xs text-muted-foreground">
                      {s.engine.mode ?? "—"}
                      {s.stats.seconds !== undefined ? ` · ${s.stats.seconds}s` : ""} · threshold {Math.round(s.score_threshold * 100)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </CardContent>
      </Card>
      {format && (
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>How {format.label} files are redacted</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <p>{format.redaction}</p>
            <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
              {[...format.limitations, ...(meta.data?.general_limitations ?? [])].map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

export default function DocumentPage() {
  const { documentId = "" } = useParams();
  const { id, path, can } = useWorkspace();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "review";
  const [focus, setFocus] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const doc = useQuery({
    queryKey: ["ws", id, "document", documentId],
    queryFn: () => api<DocumentItem>(path(`/documents/${documentId}`)),
    refetchInterval: (q) => (isRunningScan(q.state.data?.latest_scan?.status) ? 1500 : false),
  });
  useDocumentTitle(doc.data?.filename ?? "Document");
  const refresh = () => qc.invalidateQueries({ queryKey: ["ws", id] });
  const rescan = useMutation({
    mutationFn: () => api(path(`/documents/${documentId}/scans`), { method: "POST" }),
    onSuccess: () => {
      refresh();
      toast.success("Scan started. Earlier decisions are carried over to identical values.");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const remove = useMutation({
    mutationFn: () => api(path(`/documents/${documentId}`), { method: "DELETE" }),
    onSuccess: () => {
      refresh();
      toast.success("Document deleted");
      navigate("/app/documents");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const original = useMutation({
    mutationFn: () => downloadFile(path(`/documents/${documentId}/original`), doc.data?.filename ?? "document"),
    onError: (e) => toast.error(errorMessage(e)),
  });

  if (doc.isLoading) return <Spinner />;
  if (doc.isError) return <ErrorState error={doc.error} retry={doc.refetch} />;
  const d = doc.data!;
  const scan = d.latest_scan;
  const running = isRunningScan(scan?.status);
  const setTab = (t: string) => setParams({ tab: t }, { replace: true });

  return (
    <>
      <Link to="/app/documents" className="mb-3 inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft className="size-4" /> Library
      </Link>
      <PageHeader
        title={<span className="break-all">{d.filename}</span>}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <FormatBadge format={d.format} /> <DocumentStatusBadge status={d.status} /> {bytes(d.size_bytes)} · uploaded {formatDate(d.created_at)}
          </span>
        }
        actions={
          can("member") && (
            <>
              <Button variant="outline" onClick={() => rescan.mutate()} loading={rescan.isPending} disabled={running || !d.original_stored}>
                <RefreshCw /> Rescan
              </Button>
              <Button variant="outline" onClick={() => original.mutate()} loading={original.isPending} disabled={!d.original_stored} title="Download the unredacted original (audited)">
                <Download /> Original
              </Button>
              <Button variant="ghost" onClick={() => setDeleting(true)} aria-label="Delete document">
                <Trash2 />
              </Button>
            </>
          )
        }
      />
      {running && scan && <ScanProgress scan={scan} />}
      {scan?.status === "failed" && (
        <Alert tone="error" title="The scan failed" className="mb-6">
          {scan.error_message}
        </Alert>
      )}
      {(scan?.warnings ?? []).length > 0 && !running && (
        <Alert tone="warning" title="Check these manually" className="mb-6">
          <ul className="list-disc pl-5">
            {scan!.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </Alert>
      )}
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="review">Review findings{d.finding_counts?.pending ? ` (${d.finding_counts.pending})` : ""}</TabsTrigger>
          <TabsTrigger value="preview">Preview & redaction editor</TabsTrigger>
          <TabsTrigger value="export">Export</TabsTrigger>
          <TabsTrigger value="ai">AI assistant</TabsTrigger>
          <TabsTrigger value="details">Details</TabsTrigger>
        </TabsList>
        <TabsContent value="review">
          <FindingsPanel
            doc={d}
            onShowInPreview={(f) => {
              setFocus(f.id);
              setTab("preview");
            }}
          />
        </TabsContent>
        <TabsContent value="preview">
          <PreviewPanel doc={d} focus={focus} />
        </TabsContent>
        <TabsContent value="export">
          <ExportPanel doc={d} />
        </TabsContent>
        <TabsContent value="ai">
          <AIPanel doc={d} />
        </TabsContent>
        <TabsContent value="details">
          <DetailsPanel doc={d} />
        </TabsContent>
      </Tabs>
      <NoGuaranteeNote className="mt-6" />
      <ConfirmDialog
        open={deleting}
        onOpenChange={setDeleting}
        title={`Delete “${d.filename}”?`}
        description="The original, its findings and all its exports are deleted and their encryption keys destroyed. This cannot be undone."
        onConfirm={() => remove.mutate()}
        loading={remove.isPending}
      />
    </>
  );
}
