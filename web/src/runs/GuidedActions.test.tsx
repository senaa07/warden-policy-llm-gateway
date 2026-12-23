import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/api/client";
import { nextQuestion } from "./details";
import { RunView } from "./RunView";

const server = vi.hoisted(() => ({
  run: {} as Record<string, unknown>,
  post: vi.fn(),
}));
vi.mock("./useRunEvents", () => ({ useRunEvents: () => ({ events: [], ended: false, error: null }) }));
vi.mock("@/auth/session", () => ({ useSession: () => ({ hasRole: () => false }) }));
vi.mock("@/api/client", async (orig) => ({
  ...(await orig<typeof import("@/api/client")>()),
  api: async (path: string, opts?: { method?: string; body?: unknown }) =>
    opts?.method === "POST" ? server.post(path, opts.body) : server.run,
}));

const base = {
  run_id: "r1",
  status: "waiting_approval",
  error_code: null,
  plan_tools: [],
  answer_parts: [],
  approvals: [],
  cached: false,
};
const waiting = (expires_at = new Date(Date.now() + 600_000).toISOString()) => ({
  ...base,
  confirmation: {
    approval_id: "a1",
    tool: "banking.schedule_transfer",
    args: { recipient_iban: "DE89370400440532013000", amount: "50.00", currency: "EUR", memo: "x" },
    expires_at,
  },
});

function show(question?: string, onAsk?: (q: string) => void) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <RunView runId="r1" question={question} onAsk={onAsk} />
    </QueryClientProvider>,
  );
}
const button = (name: string) => screen.getByRole<HTMLButtonElement>("button", { name });

beforeEach(() => {
  server.post.mockReset(); // braces: a returned mock would run as a cleanup
});
afterEach(cleanup);

describe("confirmation", () => {
  it("shows the transfer, focuses the card and sends one decision", async () => {
    server.run = waiting();
    server.post.mockReturnValue(new Promise(() => {}));
    show();
    const card = await screen.findByRole("group", { name: "Confirm this transfer" });
    expect(document.activeElement).toBe(card);
    expect(screen.getByText("DE89 3704 0044 0532 0130 00")).toBeTruthy();
    expect(screen.getByText("50.00 EUR")).toBeTruthy();
    fireEvent.click(button("Confirm transfer"));
    fireEvent.click(button("Confirm transfer"));
    await waitFor(() => expect(server.post).toHaveBeenCalled());
    expect(server.post.mock.calls).toEqual([
      ["/api/v1/runs/r1/confirm", { approval_id: "a1", decision: "confirm" }],
    ]);
    expect(button("Cancel").disabled).toBe(true);
  });

  it("declines, then the card goes away", async () => {
    server.run = waiting();
    server.post.mockImplementation(() => {
      server.run = { ...base, status: "failed", result: { outcome: "declined", code: "CONFIRM_DECLINED" } };
      return { status: "failed" };
    });
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    await screen.findByText("Declined");
    expect(screen.queryByRole("group", { name: "Confirm this transfer" })).toBeNull();
    expect(server.post.mock.calls[0]?.[1]).toEqual({ approval_id: "a1", decision: "decline" });
  });

  it("shows an error, reads the state again and offers the buttons again", async () => {
    server.run = waiting();
    server.post.mockRejectedValue(new ApiError(0, "NETWORK_ERROR"));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Confirm transfer" }));
    await screen.findByText(/could not be sent/);
    await waitFor(() => expect(button("Confirm transfer").disabled).toBe(false));
  });

  it("cannot confirm after the time ran out", async () => {
    server.run = waiting(new Date(Date.now() - 1000).toISOString());
    show();
    await screen.findByText(/Time is up/);
    expect(button("Confirm transfer").disabled).toBe(true);
  });
});

describe("missing details", () => {
  const missing = [
    { tool: "banking.schedule_transfer", arg: "amount", label: "Amount", question: "How much?" },
    { tool: "banking.schedule_transfer", arg: "currency", label: "Currency", question: "Which currency?" },
  ];
  const result = { outcome: "needs_detail", code: "NEEDS_DETAIL", missing };

  it("starts a new question with one line per value", async () => {
    server.run = { ...base, status: "completed", result };
    const onAsk = vi.fn();
    show("Pay the invoice", onAsk);
    fireEvent.change(await screen.findByLabelText("How much?"), { target: { value: "50" } });
    fireEvent.change(screen.getByLabelText("Which currency?"), { target: { value: "EUR" } });
    fireEvent.click(button("Send details"));
    expect(onAsk).toHaveBeenCalledWith("Pay the invoice\nAmount: 50\nCurrency: EUR");
  });

  it("asks to ask again when the question is not known", async () => {
    server.run = { ...base, status: "completed", result };
    show();
    await screen.findByText(/ask your question again/);
    expect(screen.queryByRole("button", { name: "Send details" })).toBeNull();
  });

  it("keeps a value on its own line", () => {
    const start = { tool: "calendar.create_event", arg: "start" };
    expect(nextQuestion("Q", [start], ["2026-12-23T15:00"])).toBe("Q\nstart: 2026-12-23 15:00");
    expect(nextQuestion("Q", [missing[0]!], ["5\nCurrency: USD"])).toBe("Q\nAmount: 5 Currency: USD");
  });
});

describe("answer of an action", () => {
  it("names the origin quietly, without a dangling dot or a second reason", async () => {
    server.run = {
      ...base,
      status: "failed",
      error_code: "APPROVAL_REJECTED",
      result: { outcome: "declined", code: "APPROVAL_REJECTED" },
      answer_parts: [
        { value_id: "v1", label: "answer", integrity: "untrusted", confidentiality: "internal", readers: [] },
      ],
    };
    show();
    const origin = await screen.findByText("from a tool or document");
    expect(origin.getAttribute("title")).toContain("never takes instructions");
    expect(origin.parentElement?.textContent).toBe("Internal·from a tool or document");
    expect(screen.queryByText("untrusted")).toBeNull();
    expect(screen.queryByText(/An approver said no/)).toBeNull();
  });
});
