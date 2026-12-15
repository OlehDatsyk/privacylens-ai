import { useQuery } from "@tanstack/react-query";
import { ArrowRight, FileSearch, ShieldAlert } from "lucide-react";
import { Link } from "react-router";
import { CategoryBadge, DocumentStatusBadge, ErrorState, ExportStatusBadge, FormatBadge, NoGuaranteeNote, Spinner, Stat, Table } from "@/components/common";
import { UploadDropzone } from "@/components/Upload";
import { Button } from "@/components/ui/button";
import { Alert, Card, CardContent, CardDescription, CardHeader, CardTitle, EmptyState, PageHeader, Progress } from "@/components/ui/primitives";
import { api } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import { useDocumentTitle, useMeta } from "@/lib/hooks";
import type { DocumentItem, ExportItem, Paged, Usage, Workspace } from "@/lib/types";
import { bytes, formatNumber, timeAgo } from "@/lib/utils";

export default function Dashboard() {
  useDocumentTitle("Dashboard");
  const { id, path, workspace } = useWorkspace();
  const meta = useMeta();
  const ws = useQuery({ queryKey: ["ws", id, "workspace"], queryFn: () => api<Workspace & { usage: Usage }>(path("")) });
  const docs = useQuery({
    queryKey: ["ws", id, "documents", "recent"],
    queryFn: () => api<Paged<DocumentItem>>(path("/documents?limit=8")),
    refetchInterval: (q) => (q.state.data?.items.some((d) => d.status === "scanning") ? 2000 : false),
  });
  const exports = useQuery({ queryKey: ["ws", id, "exports", "recent"], queryFn: () => api<Paged<ExportItem>>(path("/exports?limit=5")) });

  if (docs.isLoading || ws.isLoading) return <Spinner />;
  if (docs.isError) return <ErrorState error={docs.error} retry={docs.refetch} />;
  const items = docs.data?.items ?? [];
  const usage = ws.data?.usage;
  const pending = items.reduce((n, d) => n + (d.finding_counts?.pending ?? 0), 0);
  const confirmed = items.reduce((n, d) => n + (d.finding_counts?.confirmed ?? 0), 0);
  const categories: Record<string, number> = {};
  for (const d of items) {
    for (const [c, n] of Object.entries(d.latest_scan?.stats?.by_category ?? {})) categories[c] = (categories[c] ?? 0) + n;
  }

  return (
    <>
      <PageHeader
        title="Dashboard"
        description={`Workspace “${workspace.name}”. Detection runs on ${meta.data?.detection.ner ? "patterns, checksums and a language model" : "patterns and checksums"}; AI is ${workspace.ai_mode === "off" ? "off" : `in ${workspace.ai_mode} mode`}.`}
        actions={
          <Button asChild>
            <Link to="/app/documents">
              <FileSearch /> Document library
            </Link>
          </Button>
        }
      />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Documents" value={formatNumber(usage?.documents ?? docs.data?.total ?? 0)} hint={usage ? `of ${usage.max_documents} allowed` : undefined} />
        <Stat label="Findings pending review (recent)" value={formatNumber(pending)} hint="Nothing is redacted until confirmed" />
        <Stat label="Confirmed for redaction (recent)" value={formatNumber(confirmed)} />
        <Stat
          label="Encrypted storage used"
          value={bytes(usage?.storage_bytes ?? 0)}
          hint={usage ? <Progress value={usage.storage_bytes / usage.max_storage_bytes} label="Storage used" /> : undefined}
        />
      </div>

      {items.length === 0 ? (
        <div className="mt-6 space-y-4">
          <EmptyState icon={<ShieldAlert />} title="No documents yet" description="Upload a document to find personal data and secrets in it. Use synthetic or approved test documents." />
          <UploadDropzone />
        </div>
      ) : (
        <div className="mt-6 grid gap-6 xl:grid-cols-3">
          <Card className="xl:col-span-2">
            <CardHeader className="flex-row items-center justify-between">
              <CardTitle>Recent documents</CardTitle>
              <Link to="/app/documents" className="inline-flex items-center gap-1 text-sm text-accent hover:underline">
                All documents <ArrowRight className="size-3.5" />
              </Link>
            </CardHeader>
            <CardContent>
              <Table>
                <thead>
                  <tr>
                    <th>Document</th>
                    <th>Status</th>
                    <th className="text-right">Pending</th>
                    <th className="hidden md:table-cell">Uploaded</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((d) => (
                    <tr key={d.id}>
                      <td className="max-w-xs">
                        <Link className="block truncate font-medium text-foreground hover:text-accent" to={`/app/documents/${d.id}`}>
                          {d.filename}
                        </Link>
                        <FormatBadge format={d.format} />
                      </td>
                      <td>
                        <DocumentStatusBadge status={d.status} />
                      </td>
                      <td className="text-right tabular-nums">{d.finding_counts?.pending ?? 0}</td>
                      <td className="hidden text-xs text-muted-foreground md:table-cell">{timeAgo(d.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </CardContent>
          </Card>
          <div className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>What was found</CardTitle>
                <CardDescription>Categories across the recent documents' latest scans.</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                {Object.keys(categories).length === 0 && <p className="text-sm text-muted-foreground">No findings yet.</p>}
                {Object.entries(categories)
                  .sort((a, b) => b[1] - a[1])
                  .map(([c, n]) => (
                    <CategoryBadge key={c} category={c} label={`${meta.data?.categories[c] ?? c}: ${n}`} />
                  ))}
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Recent exports</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {(exports.data?.items ?? []).length === 0 && <p className="text-sm text-muted-foreground">No exports yet.</p>}
                {(exports.data?.items ?? []).map((e) => (
                  <Link key={e.id} to={`/app/documents/${e.document_id}?tab=export`} className="flex items-center justify-between gap-2 text-sm hover:text-accent">
                    <span className="truncate">{e.filename}</span>
                    <ExportStatusBadge status={e.status} />
                  </Link>
                ))}
              </CardContent>
            </Card>
            <UploadDropzone compact />
          </div>
        </div>
      )}
      {workspace.ai_mode === "content" && (
        <Alert tone="warning" className="mt-6" title="AI content mode is on">
          AI tasks you run in this workspace send document text to the external AI provider. An admin can switch this off in Privacy settings.
        </Alert>
      )}
      <NoGuaranteeNote className="mt-6" />
    </>
  );
}
