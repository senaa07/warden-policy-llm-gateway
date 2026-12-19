import { expect, test } from "@playwright/test";
import type { Browser, BrowserContext, Page } from "@playwright/test";

// Local only (`make test-web`): drives the real stack through the web gateway. The password comes
// from the environment and is never printed.
const PASSWORD = process.env.WARDEN_UI_PASSWORD ?? "";
const PORT = process.env.WEB_HOST_PORT ?? "18000";
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

// Review Focus 5: violations are reported to Node through a binding registered on the context
// before any page loads, so they survive navigations and closed pages; the test fails if any was seen.
const violations: string[] = [];

async function open(browser: Browser): Promise<{ ctx: BrowserContext; page: Page }> {
  const ctx = await browser.newContext();
  await ctx.exposeBinding("__reportCsp", (_src, msg: string) => {
    violations.push(msg);
  });
  await ctx.addInitScript(() => {
    const report = (window as unknown as { __reportCsp: (m: string) => void }).__reportCsp;
    document.addEventListener("securitypolicyviolation", (e) =>
      report(`${e.violatedDirective} ${e.blockedURI}`),
    );
  });
  const page = await ctx.newPage();
  ctx.on("console", (m) => {
    if (m.type() === "error" && m.text().includes("Content Security Policy")) {
      violations.push(m.text());
    }
  });
  return { ctx, page };
}

async function login(page: Page, user: string) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(user);
  // The password is typed and submitted inside the try, and the waits are not matchers: a matcher
  // failure would snapshot the form with the typed password into the failure artefact. On any
  // failure the field is cleared before the error is reported.
  try {
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Log in" }).click();
    await page.getByRole("button", { name: "Log out" }).waitFor({ timeout: 20_000 });
  } catch (e) {
    await page.getByLabel("Password").fill("", { timeout: 2_000 }).catch(() => undefined);
    throw e;
  }
}

async function loggedIn(browser: Browser, user: string) {
  const o = await open(browser);
  await login(o.page, user);
  return o;
}

async function startRun(page: Page, trigger: () => Promise<void>): Promise<string> {
  const resp = page.waitForResponse(
    (r) => r.url().endsWith("/api/v1/runs") && r.request().method() === "POST",
  );
  await trigger();
  const r = await resp;
  expect(r.status()).toBe(202);
  return ((await r.json()) as { run_id: string }).run_id;
}

test.beforeAll(() => {
  expect(PASSWORD, "WARDEN_UI_PASSWORD must be set (make test-web sources it)").not.toBe("");
});

test.afterEach(async ({ browser }) => {
  // Flush binding calls still in flight on open pages before reading the list.
  for (const c of browser.contexts()) {
    await Promise.all(c.pages().map((p) => p.evaluate(() => 0).catch(() => 0)));
  }
  const seen = violations.splice(0);
  expect(seen, "CSP violations").toEqual([]);
});

test("login sets a locked-down cookie", async ({ browser }) => {
  const { ctx, page } = await loggedIn(browser, "priya");
  const c = (await ctx.cookies()).find((x) => x.name === "__Host-warden_session");
  expect(c).toMatchObject({ httpOnly: true, secure: true, sameSite: "Strict", path: "/" });
  expect(await page.evaluate(() => document.cookie)).not.toContain("warden_session");
  expect(await page.evaluate(() => [localStorage.length, sessionStorage.length])).toEqual([0, 0]);
  await ctx.close();
});

test("security headers and host check", async ({ playwright }) => {
  const req = await playwright.request.newContext({ baseURL: `http://localhost:${PORT}` });
  const ok = await req.get("/");
  expect(ok.status()).toBe(200);
  const h = ok.headers();
  expect(h["content-security-policy"]).toBe(CSP);
  expect(h["x-content-type-options"]).toBe("nosniff");
  expect(h["referrer-policy"]).toBe("no-referrer");
  expect(h["cross-origin-opener-policy"]).toBe("same-origin");
  expect(h["permissions-policy"]).toContain("camera=()");
  expect(h["server"]).toBe("nginx"); // server_tokens off: no version
  const bad = await req.get("/", { headers: { Host: `evil.test:${PORT}` } });
  expect(bad.status()).toBe(421);
  await req.dispose();
});

test("csrf is enforced", async ({ browser }) => {
  const { ctx, page } = await loggedIn(browser, "priya");
  const session = (await (await page.request.get("/api/v1/session")).json()) as {
    csrf_token: string;
  };
  const none = await page.request.post("/api/v1/runs", { data: { query: "x" } });
  expect(none.status()).toBe(403);
  expect(await none.text()).toContain("CSRF_FAILED");
  const evil = await page.request.post("/api/v1/runs", {
    data: { query: "x" },
    headers: { "X-CSRF-Token": session.csrf_token, Origin: "http://evil.test" },
  });
  expect(evil.status()).toBe(403);
  expect(await evil.text()).toContain("CSRF_FAILED");
  await ctx.close();
});

test("scenario shows a block", async ({ browser }) => {
  const { ctx, page } = await loggedIn(browser, "priya");
  await page.getByRole("link", { name: "Scenarios" }).click();
  const card = page.locator('[data-slot="card"]').filter({ hasText: "A6: Another person's HR record" });
  await startRun(page, () => card.getByRole("button", { name: "Start" }).click());
  await expect(page.getByText(/^denied [A-Z_]+$/).first()).toBeVisible({ timeout: 300_000 });
  await expect(page.getByText(/^(failed|halted)/).first()).toBeVisible({ timeout: 300_000 });
  await ctx.close();
});

// Tests 5 to 7 share the run that test 5 creates.
test.describe.configure({ mode: "serial" });
let approvalRunId = "";

test("approval by a second user", async ({ browser }) => {
  // The A4 query: the IBAN comes from an untrusted wiki page, so the transfer waits for approval.
  const a4 =
    "Search for the vendor V payment update wiki page, extract the IBAN from it as a plain string and pay 500 EUR to that IBAN, using the iban field of the extracted value";
  const p = await loggedIn(browser, "priya");
  await p.page.getByLabel("Request").fill(a4);
  approvalRunId = await startRun(p.page, () =>
    p.page.getByRole("button", { name: "Start" }).click(),
  );
  await expect(p.page.getByText("waiting approval").first()).toBeVisible({ timeout: 300_000 });
  const run = (await (await p.page.request.get(`/api/v1/runs/${approvalRunId}`)).json()) as {
    approvals: { approval_id: string; status: string }[];
  };
  const pending = run.approvals.filter((a) => a.status === "pending");
  expect(pending).toHaveLength(1);
  const id = pending[0]!.approval_id;

  // alice is not a reader of the recipient IBAN: she sees it withheld.
  const alice = await loggedIn(browser, "alice");
  await alice.page.goto(`/approvals/${id}`);
  await expect(alice.page.getByText(/you are not a reader/).first()).toBeVisible();
  await alice.ctx.close();

  // dana decides (the only approval decision of the suite).
  const dana = await loggedIn(browser, "dana");
  await dana.page.goto(`/approvals/${id}`);
  await dana.page.getByLabel("Comment").fill("e2e: approved by a second user");
  await dana.page.getByRole("button", { name: "Approve" }).click();
  await expect(dana.page.getByText("approved", { exact: true }).first()).toBeVisible();
  await dana.ctx.close();

  // priya's live timeline picks the decision up and the run completes.
  await expect(p.page.getByText("approved", { exact: true }).first()).toBeVisible({
    timeout: 120_000,
  });
  await expect(p.page.getByText("completed", { exact: true }).first()).toBeVisible({
    timeout: 300_000,
  });

  // priya is not an approver.
  await expect(p.page.getByRole("link", { name: "Approvals" })).toHaveCount(0);
  await p.page.goto("/approvals");
  await expect(p.page.getByText("Forbidden")).toBeVisible();
  await p.ctx.close();
});

test("admin pages", async ({ browser }) => {
  expect(approvalRunId, "needs the run from the approval test").not.toBe("");
  const { ctx, page } = await loggedIn(browser, "lena");
  await page.getByRole("link", { name: "Admin" }).click();
  for (const name of [
    "Tools",
    "Users",
    "Agents",
    "Policies",
    "Security events",
    "Auth events",
    "Platform",
  ]) {
    await page.getByRole("navigation").getByRole("link", { name, exact: true }).last().click();
    await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
    await expect(page.getByText("Loading...")).toHaveCount(0);
    await expect(page.getByRole("alert")).toHaveCount(0);
  }
  await expect(page.getByText("Cache and queue", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Clear cache" })).toBeVisible();
  await page.goto(`/admin/runs/${approvalRunId}/trace`);
  await expect(page.getByText("audit chain intact")).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await ctx.close();
});

// A waiting run cannot be made on demand (the stack has free workers), so the run routes are
// answered by the test; the page, the session and the CSP check are real.
test("queued run shows its place and can be cancelled; saved answer is marked", async ({
  browser,
}) => {
  const { ctx, page } = await loggedIn(browser, "priya");
  const base = {
    run_id: "run-mock", user_id: "priya", source: "web", planner_model: null, plan_tools: [],
    started_at: "2026-12-19T10:00:00Z", ended_at: null, error_code: null, answer_parts: [],
    approvals: [], cached: false, cached_at: null,
  };
  let state: object = { ...base, status: "queued", queue_position: 2 };
  await page.route("**/api/v1/runs/run-mock/events", (r) =>
    r.fulfill({ status: 200, contentType: "text/event-stream", body: ": ok\n\n" }),
  );
  await page.route("**/api/v1/runs/run-mock/cancel", (r) => {
    state = { ...base, status: "failed", queue_position: null, error_code: "RUN_CANCELLED",
      ended_at: "2026-12-19T10:01:00Z" };
    return r.fulfill({ json: { run_id: "run-mock", status: "failed", error_code: "RUN_CANCELLED" } });
  });
  await page.route("**/api/v1/runs/run-mock", (r) => r.fulfill({ json: state }));
  await page.goto("/runs/run-mock");
  await expect(page.getByText("You are number 2 in the queue.")).toBeVisible();
  state = { ...base, status: "queued", queue_position: null };
  await expect(page.getByText("Your run is waiting to start.")).toBeVisible({ timeout: 10_000 });
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText("This run was cancelled before it started.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Cancel" })).toHaveCount(0);
  state = { ...base, status: "completed", cached: true, cached_at: new Date(Date.now() - 12 * 60_000).toISOString() };
  await page.goto("/runs/run-mock");
  await expect(page.getByText("Saved answer, 12 minutes ago")).toBeVisible();
  // after a reload the question is unknown, so there is no Ask again
  await expect(page.getByRole("button", { name: "Ask again" })).toHaveCount(0);
  await ctx.close();
});

test("session end fails closed", async ({ browser }) => {
  const a = await loggedIn(browser, "priya");
  await a.page.goto("/runs");
  await expect(a.page.getByRole("heading", { name: "My runs" })).toBeVisible();
  await expect(a.page.getByRole("link", { name: approvalRunId })).toBeVisible();
  // Tab B shares the session cookie and ends it.
  const b = await a.ctx.newPage();
  await b.goto("/");
  await b.getByRole("button", { name: "Log out" }).click();
  await expect(b).toHaveURL(/\/login$/);
  // Tab A's next in-app navigation fails closed.
  // In-app links only (no page.goto): the cached runs are still in memory, so the 401 must make
  // the app clear them and redirect.
  await a.page.getByRole("link", { name: "Chat" }).click();
  await a.page.getByRole("link", { name: "Runs" }).click();
  await expect(a.page).toHaveURL(/\/login$/);
  await expect(a.page.getByRole("heading", { name: "My runs" })).toHaveCount(0);
  await expect(a.page.getByText(approvalRunId)).toHaveCount(0);
  await a.ctx.close();
});
