// The only place the app talks to the network. Fails closed: 401 -> onUnauthorized, every
// other failure is an ApiError the caller must handle; nothing resolves as "allowed" on error.

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message?: string) {
    super(message ?? code);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

let csrfToken: string | null = null; // module memory only: never storage, never a cookie
let onUnauthorized: () => void = () => {};

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function setOnUnauthorized(fn: () => void): void {
  onUnauthorized = fn;
}

type Method = "GET" | "POST" | "PUT" | "PATCH";

async function errorFrom(res: Response): Promise<ApiError> {
  try {
    const body: unknown = await res.json();
    if (body && typeof body === "object") {
      const { code, message } = body as { code?: unknown; message?: unknown };
      if (typeof code === "string") {
        return new ApiError(res.status, code, typeof message === "string" ? message : code);
      }
    }
  } catch {
    // not JSON: fall through
  }
  return new ApiError(res.status, "UPSTREAM_ERROR");
}

export async function api<T>(
  path: string,
  opts: { method?: Method; body?: unknown; signal?: AbortSignal } = {},
): Promise<T> {
  if (!path.startsWith("/api/v1/")) throw new ApiError(0, "BAD_PATH");
  const method = opts.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  const init: RequestInit = { method, headers, credentials: "same-origin" };
  if (opts.signal) init.signal = opts.signal;
  if (method !== "GET") {
    headers["Content-Type"] = "application/json";
    if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
    if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
  }
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError(0, "NETWORK_ERROR");
  }
  if (res.status === 401) {
    const err = await errorFrom(res);
    // a failed login is a 401 too, but there is no session to drop
    if (path !== "/api/v1/login") onUnauthorized();
    throw err;
  }
  if (!res.ok) throw await errorFrom(res);
  if (res.status === 204) return undefined as T;
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "UPSTREAM_ERROR");
  }
}
