/**
 * API client. The access token lives only in memory (never localStorage) to limit XSS impact; the
 * refresh token is an httpOnly, SameSite=Strict cookie scoped to /api/auth. On a 401 the client
 * refreshes once and retries. Downloads are fetched with the token and saved through blob: URLs.
 */

export class ApiError extends Error {
  status: number;
  detail: unknown;
  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

let accessToken: string | null = null;
let refreshing: Promise<boolean> | null = null;
let onSessionExpired: (() => void) | null = null;

export function setAccessToken(token: string | null) {
  accessToken = token;
}

export function getAccessToken() {
  return accessToken;
}

export function setSessionExpiredHandler(handler: (() => void) | null) {
  onSessionExpired = handler;
}

const CLIENT_HEADER = { "X-PL-Client": "web" };

export async function refreshSession(): Promise<boolean> {
  if (!refreshing) {
    // Concurrent 401s share one refresh call; the cached promise is dropped as soon as it settles.
    refreshing = (async () => {
      try {
        const res = await fetch("/api/auth/refresh", { method: "POST", credentials: "same-origin", headers: CLIENT_HEADER });
        if (!res.ok) return false;
        const data = await res.json();
        accessToken = data.access_token;
        return true;
      } catch {
        return false;
      }
    })().finally(() => {
      refreshing = null;
    });
  }
  return refreshing;
}

async function parseError(res: Response): Promise<{ message: string; detail: unknown }> {
  try {
    const data = await res.json();
    const detail = data.detail ?? data;
    if (typeof detail === "string") return { message: detail, detail };
    if (detail && typeof detail === "object" && "message" in detail && typeof detail.message === "string") {
      return { message: detail.message, detail };
    }
    return { message: JSON.stringify(detail), detail };
  } catch {
    return { message: res.statusText || `Request failed (${res.status})`, detail: null };
  }
}

export interface RequestOptions {
  method?: string;
  body?: unknown;
  form?: FormData;
  /** Raw bytes sent as application/octet-stream (document uploads). */
  raw?: Blob;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  auth?: boolean;
}

async function send(path: string, options: RequestOptions, retried: boolean): Promise<Response> {
  const headers: Record<string, string> = { ...CLIENT_HEADER, ...(options.headers ?? {}) };
  if (options.auth !== false && accessToken) headers.Authorization = `Bearer ${accessToken}`;
  let body: BodyInit | undefined;
  if (options.raw) {
    headers["Content-Type"] = "application/octet-stream";
    body = options.raw;
  } else if (options.form) body = options.form;
  else if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  const res = await fetch(path, {
    method: options.method ?? (body ? "POST" : "GET"),
    headers,
    body,
    credentials: "same-origin",
    signal: options.signal,
  });
  if (res.status === 401 && options.auth !== false && !retried) {
    if (await refreshSession()) return send(path, options, true);
    onSessionExpired?.();
  }
  if (!res.ok) {
    const { message, detail } = await parseError(res);
    throw new ApiError(res.status, message, detail);
  }
  return res;
}

export async function api<T = unknown>(path: string, options: RequestOptions = {}): Promise<T> {
  const res = await send(path, options, false);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/** Fetch a protected file as a Blob using the in-memory token. */
export async function fetchBlob(path: string, body?: unknown): Promise<{ blob: Blob; filename: string | null; headers: Headers }> {
  const res = await send(path, { body }, false);
  const disposition = res.headers.get("Content-Disposition") ?? "";
  return { blob: await res.blob(), filename: filenameFromDisposition(disposition), headers: res.headers };
}

/**
 * Upload a document as the raw request body. The file name travels in the X-Filename header (URI-encoded), so it
 * never appears in URLs or access logs.
 */
export async function uploadDocument<T>(path: string, file: File): Promise<T> {
  return api<T>(path, { method: "POST", raw: file, headers: { "X-Filename": encodeURIComponent(file.name) } });
}

export function filenameFromDisposition(header: string): string | null {
  const star = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (star) {
    try {
      return decodeURIComponent(star[1]);
    } catch {
      /* fall through */
    }
  }
  const plain = /filename="([^"]+)"/i.exec(header);
  return plain ? plain[1] : null;
}

/** Download a protected file to the user's computer without exposing a URL. */
export async function downloadFile(path: string, fallbackName: string): Promise<void> {
  const { blob, filename } = await fetchBlob(path);
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename || fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Something went wrong";
}
