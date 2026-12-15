import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, FileText, Image as ImageIcon, Scissors } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ErrorState, Spinner } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Alert, Badge, Card } from "@/components/ui/primitives";
import { api, fetchBlob } from "@/lib/api";
import { useWorkspace } from "@/lib/auth";
import type { ContentPage, ContentSegment, DocumentItem, FindingList, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";
import { ManualAddForm } from "./FindingsPanel";

const MARK: Record<FindingStatus, string> = {
  pending: "bg-warning/25 ring-1 ring-warning/60",
  confirmed: "bg-danger/25 ring-1 ring-danger/60 line-through decoration-danger/70",
  rejected: "bg-muted ring-1 ring-border",
  ignored: "bg-accent/15 ring-1 ring-accent/40",
};

/** One extracted segment with its findings highlighted (overlapping findings are merged into the first). */
function SegmentText({ segment, focus }: { segment: ContentSegment; focus?: string | null }) {
  const parts: React.ReactNode[] = [];
  let cursor = 0;
  for (const f of segment.findings ?? []) {
    if (f.start < cursor) continue;
    if (f.start > cursor) parts.push(segment.text.slice(cursor, f.start));
    parts.push(
      <mark
        key={f.id}
        id={`finding-${f.id}`}
        className={cn("rounded-sm px-0.5 text-foreground", MARK[f.status], focus === f.id && "outline outline-2 outline-accent")}
        title={`${f.entity_type} · ${f.status}`}
      >
        {segment.text.slice(f.start, f.end)}
      </mark>,
    );
    cursor = f.end;
  }
  if (cursor < segment.text.length) parts.push(segment.text.slice(cursor));
  return <>{parts}</>;
}

export function SegmentsView({ segments, focus }: { segments: ContentSegment[]; focus?: string | null }) {
  return (
    <div className="space-y-3">
      {segments.map((s) => (
        <section key={s.id} className="rounded-lg border border-border bg-background p-3" aria-label={s.label}>
          <div className="mb-1.5 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span className="font-medium">{s.label}</span>
            {s.removed_on_export && <Badge title="Metadata, comments and similar parts are removed from exports entirely">removed on export</Badge>}
          </div>
          <pre className="whitespace-pre-wrap break-words font-sans text-sm leading-relaxed text-foreground">
            {s.findings ? <SegmentText segment={s} focus={focus} /> : s.text}
          </pre>
        </section>
      ))}
    </div>
  );
}

function PdfPage({ doc, page, findings }: { doc: DocumentItem; page: number; findings: FindingList | undefined }) {
  const { path } = useWorkspace();
  // A plain string as the dependency: `path` is a new function on every render.
  const url = path(`/documents/${doc.id}/pages/${page}?zoom=1.5`);
  const [state, setState] = useState<{ src: string; width: number } | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    let objectUrl = "";
    let cancelled = false;
    setState(null);
    setError(null);
    fetchBlob(url)
      .then(({ blob, headers }) => {
        if (cancelled) return;
        objectUrl = URL.createObjectURL(blob);
        setState({ src: objectUrl, width: Number(headers.get("X-Page-Width") ?? 612) });
      })
      .catch((e) => !cancelled && setError(e));
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [url]);
  if (error) return <ErrorState error={error} />;
  if (!state) return <Spinner label="Rendering page" />;
  const boxes = (findings?.items ?? []).filter((f) => f.location.page === page && Array.isArray(f.location.rects));
  return (
    <div className="relative mx-auto w-full max-w-3xl border border-border bg-white shadow-sm">
      <img src={state.src} alt={`Page ${page + 1} of the original document`} className="block w-full" draggable={false} />
      <PageBoxes boxes={boxes.flatMap((f) => (f.location.rects ?? []).map((r) => ({ id: f.id, r, status: f.status })))} width={state.width} />
    </div>
  );
}

/** Finding boxes over the page image. Coordinates are PDF points; the image keeps the page's aspect ratio. */
function PageBoxes({ boxes, width }: { boxes: { id: string; r: number[]; status: FindingStatus }[]; width: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const [ratio, setRatio] = useState<number | null>(null);
  useEffect(() => {
    const img = ref.current?.parentElement?.querySelector("img");
    if (!img) return;
    const update = () => setRatio(img.clientWidth / width);
    update();
    const ro = new ResizeObserver(update);
    ro.observe(img);
    return () => ro.disconnect();
  }, [width]);
  return (
    <div ref={ref} className="pointer-events-none absolute inset-0" aria-hidden>
      {ratio !== null &&
        boxes.map(({ id, r, status }, i) => (
          <span
            key={`${id}-${i}`}
            className={cn("absolute rounded-[2px]", status === "confirmed" ? "bg-black/85" : status === "pending" ? "bg-warning/35 ring-1 ring-warning" : "ring-1 ring-muted-foreground/60")}
            style={{ left: r[0] * ratio, top: r[1] * ratio, width: (r[2] - r[0]) * ratio, height: (r[3] - r[1]) * ratio }}
          />
        ))}
    </div>
  );
}

export function PreviewPanel({ doc, focus }: { doc: DocumentItem; focus?: string | null }) {
  const { id, path, can } = useWorkspace();
  const [view, setView] = useState<"text" | "pages">("text");
  const [page, setPage] = useState(0);
  const [selection, setSelection] = useState("");
  const container = useRef<HTMLDivElement>(null);
  const pages = Number(doc.properties?.pages ?? 0);
  const content = useQuery({
    queryKey: ["ws", id, "content", doc.id, doc.latest_scan_id],
    queryFn: () => api<ContentPage>(path(`/documents/${doc.id}/content?limit=2000`)),
    enabled: can("member") && Boolean(doc.original_stored),
    staleTime: 60_000,
  });
  const findings = useQuery({
    queryKey: ["ws", id, "findings", doc.id, doc.latest_scan_id, "all"],
    queryFn: () => api<FindingList>(path(`/documents/${doc.id}/findings?limit=1000`)),
    enabled: doc.format === "pdf" && Boolean(doc.latest_scan_id),
  });

  useEffect(() => {
    if (focus) document.getElementById(`finding-${focus}`)?.scrollIntoView({ block: "center", behavior: "smooth" });
  }, [focus, content.data]);

  useEffect(() => {
    const onUp = () => {
      const sel = window.getSelection();
      const text = sel?.toString().trim() ?? "";
      if (text && container.current && sel?.anchorNode && container.current.contains(sel.anchorNode)) setSelection(text.slice(0, 500));
    };
    document.addEventListener("mouseup", onUp);
    return () => document.removeEventListener("mouseup", onUp);
  }, []);

  if (!can("member")) return <Alert tone="info">Viewers cannot see the original document's text. Ask an admin for the Member role, or open a redacted export.</Alert>;
  if (!doc.original_stored) return <Alert tone="warning">The original file has been deleted.</Alert>;
  if (content.isLoading) return <Spinner label="Extracting text" />;
  if (content.isError) return <ErrorState error={content.error} retry={content.refetch} />;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        {doc.format === "pdf" && pages > 0 && (
          <div className="inline-flex rounded-lg border border-border p-0.5" role="group" aria-label="Preview mode">
            <Button size="sm" variant={view === "text" ? "secondary" : "ghost"} onClick={() => setView("text")}>
              <FileText /> Text
            </Button>
            <Button size="sm" variant={view === "pages" ? "secondary" : "ghost"} onClick={() => setView("pages")}>
              <ImageIcon /> Pages
            </Button>
          </div>
        )}
        <div className="flex flex-wrap gap-1.5 text-xs">
          <span className="rounded-sm bg-warning/25 px-1.5 py-0.5 ring-1 ring-warning/60">pending</span>
          <span className="rounded-sm bg-danger/25 px-1.5 py-0.5 line-through ring-1 ring-danger/60">will be redacted</span>
          <span className="rounded-sm bg-muted px-1.5 py-0.5 ring-1 ring-border">not sensitive</span>
          <span className="rounded-sm bg-accent/15 px-1.5 py-0.5 ring-1 ring-accent/40">kept</span>
        </div>
        <span className="ml-auto text-xs text-muted-foreground">Select text in the preview to redact something the detectors missed.</span>
      </div>

      {selection && (
        <Card className="border-accent/40 p-4">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <Scissors className="size-4" aria-hidden /> Redact the selected text
          </h3>
          <ManualAddForm doc={doc} initialText={selection} onDone={() => setSelection("")} />
        </Card>
      )}

      {view === "pages" && doc.format === "pdf" ? (
        <div className="space-y-3">
          <div className="flex items-center justify-center gap-2 text-sm">
            <Button size="sm" variant="outline" disabled={page <= 0} onClick={() => setPage(page - 1)} aria-label="Previous page">
              <ChevronLeft />
            </Button>
            <span className="tabular-nums">
              Page {page + 1} of {pages}
            </span>
            <Button size="sm" variant="outline" disabled={page >= pages - 1} onClick={() => setPage(page + 1)} aria-label="Next page">
              <ChevronRight />
            </Button>
          </div>
          <PdfPage doc={doc} page={page} findings={findings.data} />
          <p className="text-center text-xs text-muted-foreground">
            Boxes show where findings are. In the export the text under confirmed boxes is removed from the file, not just covered.
          </p>
        </div>
      ) : (
        <div ref={container}>
          {content.data!.segments.length === 0 ? (
            <Alert tone="warning">No text could be extracted. Scanned pages (images) are not read: check them manually.</Alert>
          ) : (
            <SegmentsView segments={content.data!.segments} focus={focus} />
          )}
          {content.data!.truncated && <p className="mt-2 text-xs text-muted-foreground">The preview shows the first part of a very large document.</p>}
        </div>
      )}
    </div>
  );
}
