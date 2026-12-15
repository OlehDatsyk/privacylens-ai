import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch, Search, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { DocumentStatusBadge, ErrorState, FormatBadge, NoGuaranteeNote, Pagination, Spinner, Table } from "@/components/common";
import { UploadDropzone } from "@/components/Upload";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/overlay";
import { Badge, Card, EmptyState, Input, PageHeader, Select } from "@/components/ui/primitives";
import { api, errorMessage } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import { qs, useDocumentTitle } from "@/lib/hooks";
import type { DocumentItem, Paged } from "@/lib/types";
import { bytes, formatDate, timeAgo } from "@/lib/utils";

const LIMIT = 25;

export default function Library() {
  useDocumentTitle("Document library");
  const { id, path, can } = useWorkspace();
  const qc = useQueryClient();
  const [q, setQ] = useState("");
  const [format, setFormat] = useState("");
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);
  const [deleting, setDeleting] = useState<DocumentItem | null>(null);
  const docs = useQuery({
    queryKey: ["ws", id, "documents", q, format, status, offset],
    queryFn: () => api<Paged<DocumentItem>>(path(`/documents${qs({ q, format, status, limit: LIMIT, offset })}`)),
    placeholderData: (prev) => prev,
    refetchInterval: (query) => (query.state.data?.items.some((d) => d.status === "scanning") ? 2000 : false),
  });
  const remove = useMutation({
    mutationFn: (d: DocumentItem) => api(path(`/documents/${d.id}`), { method: "DELETE" }),
    onSuccess: () => {
      setDeleting(null);
      qc.invalidateQueries({ queryKey: ["ws", id] });
      toast.success("Document, findings and exports deleted");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });

  return (
    <>
      <PageHeader title="Document library" description="Uploaded documents are encrypted at rest and deleted automatically when their retention period ends." />
      <div className="mb-6">
        <UploadDropzone />
      </div>
      <Card className="p-4">
        <div className="mb-3 flex flex-wrap gap-2">
          <div className="relative min-w-56 flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted-foreground" aria-hidden />
            <Input
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setOffset(0);
              }}
              placeholder="Search by file name"
              className="pl-8"
              aria-label="Search documents"
            />
          </div>
          <Select value={format} onChange={(e) => (setFormat(e.target.value), setOffset(0))} className="w-36" aria-label="Format">
            <option value="">All formats</option>
            <option value="pdf">PDF</option>
            <option value="docx">Word</option>
            <option value="xlsx">Excel</option>
            <option value="csv">CSV</option>
            <option value="txt">Text</option>
          </Select>
          <Select value={status} onChange={(e) => (setStatus(e.target.value), setOffset(0))} className="w-36" aria-label="Status">
            <option value="">All statuses</option>
            <option value="scanning">Scanning</option>
            <option value="scanned">Scanned</option>
            <option value="failed">Failed</option>
          </Select>
        </div>
        {docs.isLoading ? (
          <Spinner />
        ) : docs.isError ? (
          <ErrorState error={docs.error} retry={docs.refetch} />
        ) : (docs.data?.items.length ?? 0) === 0 ? (
          <EmptyState icon={<FileSearch />} title={q || format || status ? "No matching documents" : "No documents yet"} description="Upload a file above to scan it." />
        ) : (
          <>
            <Table>
              <thead>
                <tr>
                  <th>Document</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th className="hidden lg:table-cell">Size</th>
                  <th className="hidden md:table-cell">Uploaded</th>
                  <th className="hidden xl:table-cell">Deleted on</th>
                  <th className="sr-only">Actions</th>
                </tr>
              </thead>
              <tbody>
                {docs.data!.items.map((d) => {
                  const c = d.finding_counts ?? {};
                  return (
                    <tr key={d.id}>
                      <td className="max-w-sm">
                        <Link to={`/app/documents/${d.id}`} className="block truncate font-medium text-foreground hover:text-accent">
                          {d.filename}
                        </Link>
                        <div className="mt-0.5 flex gap-1">
                          <FormatBadge format={d.format} />
                          {d.warnings.length > 0 && (
                            <Badge tone="amber" title={d.warnings.join("\n")}>
                              {d.warnings.length} warning{d.warnings.length > 1 ? "s" : ""}
                            </Badge>
                          )}
                        </div>
                      </td>
                      <td>
                        <DocumentStatusBadge status={d.status} />
                        {d.status === "scanning" && d.latest_scan && <div className="mt-1 text-xs text-muted-foreground">{d.latest_scan.progress}%</div>}
                      </td>
                      <td className="text-xs">
                        {c.total ? (
                          <span className="flex flex-wrap gap-1">
                            {(c.pending ?? 0) > 0 && <Badge tone="amber">{c.pending} pending</Badge>}
                            {(c.confirmed ?? 0) > 0 && <Badge tone="red">{c.confirmed} to redact</Badge>}
                            <span className="text-muted-foreground">{c.total} total</span>
                          </span>
                        ) : d.status === "scanned" ? (
                          <span className="text-muted-foreground">None detected</span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="hidden whitespace-nowrap tabular-nums lg:table-cell">{bytes(d.size_bytes)}</td>
                      <td className="hidden text-xs text-muted-foreground md:table-cell" title={formatDate(d.created_at)}>
                        {timeAgo(d.created_at)}
                      </td>
                      <td className="hidden text-xs text-muted-foreground xl:table-cell">{formatDate(d.expires_at)}</td>
                      <td className="text-right">
                        <div className="flex justify-end gap-1">
                          <Button size="sm" variant="outline" asChild>
                            <Link to={`/app/documents/${d.id}`}>Review</Link>
                          </Button>
                          {can("member") && (
                            <Button size="sm" variant="ghost" onClick={() => setDeleting(d)} aria-label={`Delete ${d.filename}`}>
                              <Trash2 />
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
            <Pagination total={docs.data!.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )}
      </Card>
      <NoGuaranteeNote className="mt-4" />
      <ConfirmDialog
        open={Boolean(deleting)}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete “${deleting?.filename}”?`}
        description="The original, its findings and all its exports are deleted. Stored files are crypto-shredded (their encryption keys are destroyed). This cannot be undone."
        onConfirm={() => deleting && remove.mutate(deleting)}
        loading={remove.isPending}
      />
    </>
  );
}
