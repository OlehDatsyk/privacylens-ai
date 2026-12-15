import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ConfidenceMeter, ExportStatusBadge, FindingStatusBadge, NoGuaranteeNote, SourceLabel } from "@/components/common";
import { VerificationReport } from "@/components/document/ExportPanel";
import { SegmentsView } from "@/components/document/PreviewPanel";
import type { ExportItem } from "@/lib/types";

describe("components", () => {
  it("labels AI and rule-based output differently", () => {
    render(
      <>
        <SourceLabel source="ai" provider="anthropic" />
        <SourceLabel source="rules" />
      </>,
    );
    expect(screen.getByText(/AI-generated/)).toBeInTheDocument();
    expect(screen.getByText(/Rule-based/)).toBeInTheDocument();
  });

  it("names review decisions plainly", () => {
    render(
      <>
        <FindingStatusBadge status="pending" />
        <FindingStatusBadge status="confirmed" />
        <FindingStatusBadge status="rejected" />
        <FindingStatusBadge status="ignored" />
        <ExportStatusBadge status="completed" />
      </>,
    );
    for (const label of ["Pending review", "Will be redacted", "Not sensitive", "Kept on purpose", "Verified"]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
  });

  it("shows confidence as a percentage", () => {
    render(<ConfidenceMeter value={0.9} />);
    expect(screen.getByText("90%")).toBeInTheDocument();
  });

  it("never claims complete detection", () => {
    render(<NoGuaranteeNote />);
    expect(screen.getByText(/can miss/i)).toBeInTheDocument();
  });

  it("highlights findings inside the extracted text", () => {
    render(
      <SegmentsView
        segments={[
          {
            id: "page:0",
            label: "Page 1",
            kind: "page",
            page: 0,
            text: "Contact jane.roe@example.com today",
            findings: [{ id: "f1", start: 8, end: 28, status: "confirmed", entity_type: "EMAIL_ADDRESS", category: "contact" }],
          },
        ]}
      />,
    );
    const mark = screen.getByText("jane.roe@example.com");
    expect(mark.tagName).toBe("MARK");
    expect(mark).toHaveAttribute("title", "EMAIL_ADDRESS · confirmed");
    expect(screen.getByText(/today/)).toBeInTheDocument();
  });

  it("shows where a failed export still leaks", () => {
    const exp = {
      verification: {
        passed: false,
        values_checked: 2,
        checks: [
          { name: "Redacted values absent from text", passed: false, detail: "1 value found" },
          { name: "Metadata cleared", passed: true },
        ],
        leak_locations: ["document properties"],
      },
    } as unknown as ExportItem;
    render(<VerificationReport exp={exp} />);
    expect(screen.getByText(/2 redacted values searched/)).toBeInTheDocument();
    expect(screen.getByLabelText("failed")).toBeInTheDocument();
    expect(screen.getByText("document properties")).toBeInTheDocument();
  });
});
