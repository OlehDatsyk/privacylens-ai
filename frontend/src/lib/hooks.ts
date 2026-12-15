import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { api } from "./api";
import type { Meta } from "./types";

export function usePublicConfig() {
  return useQuery({
    queryKey: ["public-config"],
    queryFn: () => api<{ registration_enabled: boolean }>("/api/auth/config", { auth: false }),
    staleTime: Infinity,
  });
}

/** Server capabilities: formats and their limitations, entity types, detection engine, AI status, limits. */
export function useMeta() {
  return useQuery({ queryKey: ["meta"], queryFn: () => api<Meta>("/api/meta", { auth: false }), staleTime: 5 * 60_000 });
}

export function useDocumentTitle(title: string | undefined) {
  useEffect(() => {
    document.title = title ? `${title} · PrivacyLens AI` : "PrivacyLens AI";
  }, [title]);
}

/** Build a query string, skipping empty values. */
export function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== null && v !== undefined && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}
