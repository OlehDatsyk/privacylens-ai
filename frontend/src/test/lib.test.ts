import { describe, expect, it } from "vitest";
import { filenameFromDisposition } from "@/lib/api";
import { qs } from "@/lib/hooks";
import { bytes, percent } from "@/lib/utils";
import { passwordProblems } from "@/pages/Auth";

describe("helpers", () => {
  it("builds query strings without empty values", () => {
    expect(qs({ status: "pending", category: "", entity_type: null, limit: 5 })).toBe("?status=pending&limit=5");
    expect(qs({})).toBe("");
  });
  it("reads download filenames", () => {
    expect(filenameFromDisposition('attachment; filename="contract_redacted.pdf"')).toBe("contract_redacted.pdf");
  });
  it("formats sizes and percentages", () => {
    expect(bytes(512)).toBe("512 B");
    expect(bytes(2048)).toBe("2.0 KB");
    expect(bytes(3 * 1024 * 1024)).toBe("3.0 MB");
    expect(percent(0.856)).toBe("86%");
  });
  it("explains weak passwords", () => {
    expect(passwordProblems("Correct-Horse-42")).toEqual([]);
    expect(passwordProblems("short").length).toBeGreaterThan(0);
  });
});
