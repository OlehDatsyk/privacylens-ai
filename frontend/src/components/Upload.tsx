import { useQueryClient } from "@tanstack/react-query";
import { CircleCheck, Loader2, UploadCloud, XCircle } from "lucide-react";
import { type DragEvent, useRef, useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { errorMessage, uploadDocument } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import { useMeta } from "@/lib/hooks";
import type { DocumentItem } from "@/lib/types";
import { bytes, cn } from "@/lib/utils";

const ACCEPT = ".pdf,.docx,.xlsx,.csv,.txt";

interface Item {
  key: string;
  name: string;
  size: number;
  state: "waiting" | "uploading" | "done" | "error";
  message?: string;
  documentId?: string;
}

/** Drag-and-drop or pick files; each file is uploaded (and scanned automatically) one after another. */
export function UploadDropzone({ compact = false }: { compact?: boolean }) {
  const { path, id, can } = useWorkspace();
  const meta = useMeta();
  const qc = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const [items, setItems] = useState<Item[]>([]);
  const [over, setOver] = useState(false);
  const busy = items.some((i) => i.state === "uploading" || i.state === "waiting");
  const maxBytes = meta.data?.limits.max_upload_bytes ?? 20 * 1024 * 1024;

  if (!can("member")) return null;

  const update = (key: string, patch: Partial<Item>) => setItems((list) => list.map((i) => (i.key === key ? { ...i, ...patch } : i)));

  async function start(files: File[]) {
    const queued = files.map((f, n) => ({ key: `${Date.now()}-${n}-${f.name}`, name: f.name, size: f.size, state: "waiting" as const, file: f }));
    setItems((list) => [...queued.map(({ file: _file, ...rest }) => rest), ...list].slice(0, 20));
    for (const q of queued) {
      if (q.size > maxBytes) {
        update(q.key, { state: "error", message: `Larger than the ${bytes(maxBytes)} limit` });
        continue;
      }
      update(q.key, { state: "uploading" });
      try {
        const doc = await uploadDocument<DocumentItem>(path("/documents"), q.file);
        update(q.key, { state: "done", documentId: doc.id, message: doc.status === "failed" ? "Uploaded, but the scan failed" : undefined });
      } catch (e) {
        update(q.key, { state: "error", message: errorMessage(e) });
      }
      qc.invalidateQueries({ queryKey: ["ws", id] });
    }
    const ok = queued.length;
    if (ok) toast.success(ok === 1 ? "Upload finished" : `${ok} uploads finished`);
  }

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    const files = Array.from(e.dataTransfer.files ?? []);
    if (files.length) void start(files);
  };

  return (
    <div className="space-y-3">
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={onDrop}
        className={cn(
          "flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-input bg-card text-center transition-colors",
          compact ? "px-4 py-6" : "px-6 py-10",
          over && "border-accent bg-accent/5",
        )}
      >
        <UploadCloud className="size-8 text-accent" aria-hidden />
        <p className="mt-2 text-sm font-medium text-foreground">Drop files here to upload and scan</p>
        <p className="mt-1 text-xs text-muted-foreground">
          PDF, DOCX, XLSX, CSV or TXT · up to {bytes(maxBytes)} each · scanned automatically. Use synthetic or approved documents only.
        </p>
        <Button className="mt-4" variant="outline" onClick={() => input.current?.click()} disabled={busy}>
          Choose files
        </Button>
        <input
          ref={input}
          type="file"
          accept={ACCEPT}
          multiple
          className="sr-only"
          aria-label="Choose files to upload"
          onChange={(e) => {
            const files = Array.from(e.target.files ?? []);
            e.target.value = "";
            if (files.length) void start(files);
          }}
        />
      </div>
      {items.length > 0 && (
        <ul className="divide-y divide-border rounded-lg border border-border bg-card text-sm" aria-label="Uploads">
          {items.map((i) => (
            <li key={i.key} className="flex items-center gap-3 px-3 py-2">
              {i.state === "done" ? (
                <CircleCheck className="size-4 shrink-0 text-success" aria-label="Done" />
              ) : i.state === "error" ? (
                <XCircle className="size-4 shrink-0 text-danger" aria-label="Failed" />
              ) : (
                <Loader2 className="size-4 shrink-0 animate-spin text-muted-foreground" aria-label="Uploading" />
              )}
              <span className="min-w-0 flex-1">
                <span className="block truncate font-medium">{i.name}</span>
                <span className={cn("block text-xs", i.state === "error" ? "text-danger" : "text-muted-foreground")}>
                  {i.message ?? (i.state === "uploading" ? "Uploading and scanning…" : i.state === "waiting" ? "Waiting" : bytes(i.size))}
                </span>
              </span>
              {i.documentId && (
                <Button size="sm" variant="outline" asChild>
                  <Link to={`/app/documents/${i.documentId}`}>Review</Link>
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
