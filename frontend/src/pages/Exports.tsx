import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useState } from "react";
import { ErrorState, isRunningExport, Pagination, Spinner } from "@/components/common";
import { ExportRow } from "@/components/document/ExportPanel";
import { Card, EmptyState, PageHeader, Select } from "@/components/ui/primitives";
import { api } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import { qs, useDocumentTitle } from "@/lib/hooks";
import type { ExportItem, Paged } from "@/lib/types";

const LIMIT = 25;

export default function Exports() {
  useDocumentTitle("Export history");
  const { id, path, workspace } = useWorkspace();
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);
  const exports = useQuery({
    queryKey: ["ws", id, "exports", "history", status, offset],
    queryFn: () => api<Paged<ExportItem>>(path(`/exports${qs({ status, limit: LIMIT, offset })}`)),
    placeholderData: (prev) => prev,
    refetchInterval: (q) => (q.state.data?.items.some((e) => isRunningExport(e.status)) ? 2000 : false),
  });
  return (
    <>
      <PageHeader
        title="Export history"
        description={`Redacted copies are kept for ${workspace.export_retention_days} day${workspace.export_retention_days === 1 ? "" : "s"}, then their files are deleted. The history entry stays.`}
        actions={
          <Select value={status} onChange={(e) => (setStatus(e.target.value), setOffset(0))} className="w-40" aria-label="Status">
            <option value="">All exports</option>
            <option value="completed">Verified</option>
            <option value="failed">Failed</option>
            <option value="expired">Expired</option>
          </Select>
        }
      />
      <Card className="px-4">
        {exports.isLoading ? (
          <Spinner />
        ) : exports.isError ? (
          <ErrorState error={exports.error} retry={exports.refetch} />
        ) : exports.data!.items.length === 0 ? (
          <div className="py-4">
            <EmptyState icon={<Download />} title="No exports" description="Review a document's findings and create a redacted copy from its Export tab." />
          </div>
        ) : (
          <>
            <ul className="divide-y divide-border">
              {exports.data!.items.map((e) => (
                <ExportRow key={e.id} exp={e} showDocument />
              ))}
            </ul>
            <div className="pb-3">
              <Pagination total={exports.data!.total} limit={LIMIT} offset={offset} onChange={setOffset} />
            </div>
          </>
        )}
      </Card>
    </>
  );
}
