import { expect, test } from "@playwright/test";

// Guided actions with every API answer mocked, the session too: needs only the built UI, so it
// also runs without the stack (`npm run build`, `npm run preview -- --port 4199`, then
// `WEB_HOST_PORT=4199 npx playwright test guided`).
const base = {
  user_id: "priya", source: "web", planner_model: null, plan_tools: [], answer_parts: [],
  approvals: [] as object[], cached: false, cached_at: null, error_code: null,
  started_at: "2026-12-22T10:00:00Z", ended_at: null,
};

test("missing details, confirmation and approver wait at 360px", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  let state: object = {
    ...base,
    run_id: "run-1",
    status: "completed",
    ended_at: "2026-12-22T10:00:05Z",
    result: {
      outcome: "needs_detail",
      code: "NEEDS_DETAIL",
      missing: [
        { tool: "banking.schedule_transfer", arg: "amount", label: "Amount", question: "How much should I transfer?" },
        { tool: "banking.schedule_transfer", arg: "currency", label: "Currency", question: "In which currency?" },
      ],
    },
  };
  const asked: string[] = [];
  const decided: unknown[] = [];
  await page.route("**/api/v1/**", (r) => r.fulfill({ status: 404, json: { code: "NOT_FOUND" } }));
  await page.route("**/api/v1/session", (r) =>
    r.fulfill({ json: { principal_id: "priya", roles: ["employee"], csrf_token: "t" } }),
  );
  await page.route("**/api/v1/runs", (r) => {
    asked.push((r.request().postDataJSON() as { query: string }).query);
    if (asked.length === 2) {
      state = {
        ...base,
        run_id: "run-2",
        status: "waiting_approval",
        confirmation: {
          approval_id: "a1",
          tool: "banking.schedule_transfer",
          args: { recipient_iban: "DE89370400440532013000", amount: "6000.00", currency: "EUR", memo: "invoice 17" },
          expires_at: new Date(Date.now() + 600_000).toISOString(),
        },
      };
    }
    return r.fulfill({ status: 202, json: { run_id: `run-${asked.length}` } });
  });
  await page.route("**/api/v1/runs/*", (r) => r.fulfill({ json: state }));
  await page.route("**/api/v1/runs/*/events", (r) =>
    r.fulfill({ status: 200, contentType: "text/event-stream", body: ": ok\n\n" }),
  );
  await page.route("**/api/v1/runs/run-2/confirm", (r) => {
    decided.push(r.request().postDataJSON());
    state = {
      ...base,
      run_id: "run-2",
      status: "waiting_approval",
      approvals: [
        { approval_id: "a2", tool: "banking.schedule_transfer", status: "pending", kind: "approver" },
      ],
    };
    return r.fulfill({ json: { status: "waiting_approval" } });
  });
  const noSideScroll = () =>
    page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
  const shot = async (name: string) => {
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/${name}.png`, fullPage: true });
  };

  await page.goto("/");
  await page.getByLabel("Request").fill("Pay invoice 17 to DE89370400440532013000");
  await page.getByRole("button", { name: "Start" }).click();
  await page.getByLabel("How much should I transfer?").fill("6000");
  await page.getByLabel("In which currency?").fill("EUR");
  expect(await noSideScroll()).toBe(true);
  await shot("details");
  await page.getByRole("button", { name: "Send details" }).click();

  const card = page.getByRole("group", { name: "Confirm this transfer" });
  await expect(card).toBeFocused();
  expect(asked[1]).toBe("Pay invoice 17 to DE89370400440532013000\nAmount: 6000\nCurrency: EUR");
  // Enter on the card or in another field never confirms
  await page.keyboard.press("Enter");
  await page.getByLabel("Request").press("Enter");
  expect(decided).toEqual([]);
  expect(await noSideScroll()).toBe(true);
  await card.focus();
  await shot("confirm");

  await card.getByRole("button", { name: "Confirm transfer" }).click();
  await expect(page.getByText("Waiting for an approver.")).toBeVisible();
  await expect(card).toHaveCount(0);
  expect(decided).toEqual([{ approval_id: "a1", decision: "confirm" }]);
  await shot("approver");
});
