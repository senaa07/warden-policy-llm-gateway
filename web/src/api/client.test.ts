import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, setCsrfToken, setOnUnauthorized } from "./client";

const fetchMock = vi.fn();
const unauthorized = vi.fn();

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  unauthorized.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  setCsrfToken(null);
  setOnUnauthorized(unauthorized);
});
afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("post sends csrf and json", async () => {
    setCsrfToken("t1");
    fetchMock.mockResolvedValue(json(202, { run_id: "r1" }));
    await expect(api("/api/v1/runs", { method: "POST", body: { query: "q" } })).resolves.toEqual({
      run_id: "r1",
    });
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const h = init.headers as Record<string, string>;
    expect(h["X-CSRF-Token"]).toBe("t1");
    expect(h["Content-Type"]).toBe("application/json");
    expect(init.credentials).toBe("same-origin");
    expect(init.body).toBe('{"query":"q"}');
  });

  it("get sends no csrf", async () => {
    setCsrfToken("t1");
    fetchMock.mockResolvedValue(json(200, {}));
    await api("/api/v1/runs");
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(init.headers as Record<string, string>).not.toHaveProperty("X-CSRF-Token");
  });

  it("failed login 401 does not run the session-expired handler", async () => {
    fetchMock.mockResolvedValue(json(401, { code: "LOGIN_FAILED", message: "x" }));
    await expect(
      api("/api/v1/login", { method: "POST", body: { username: "u", password: "p" } }),
    ).rejects.toMatchObject({ status: 401, code: "LOGIN_FAILED" });
    expect(unauthorized).not.toHaveBeenCalled();
  });

  it("401 fails closed", async () => {
    fetchMock.mockResolvedValue(json(401, { code: "SESSION_INVALID", message: "x" }));
    await expect(api("/api/v1/session")).rejects.toMatchObject({
      status: 401,
      code: "SESSION_INVALID",
    });
    expect(unauthorized).toHaveBeenCalledTimes(1);
  });

  it("403 is not retried and keeps code", async () => {
    fetchMock.mockResolvedValue(json(403, { code: "FOUR_EYES_REQUIRED", message: "x" }));
    const err = await api("/api/v1/approvals/a/decide", { method: "POST" }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 403, code: "FOUR_EYES_REQUIRED" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(unauthorized).not.toHaveBeenCalled();
  });

  it("refuses foreign paths", async () => {
    await expect(api("https://evil.test/x")).rejects.toMatchObject({ code: "BAD_PATH" });
    await expect(api("/v1/x")).rejects.toMatchObject({ code: "BAD_PATH" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("non-json error", async () => {
    fetchMock.mockResolvedValue(new Response("<html>bad gateway</html>", { status: 502 }));
    await expect(api("/api/v1/runs")).rejects.toMatchObject({
      status: 502,
      code: "UPSTREAM_ERROR",
    });
  });
});
