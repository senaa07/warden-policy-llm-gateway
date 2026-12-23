import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthEvents } from "./AuthEvents";

vi.mock("@/api/client", async (orig) => ({
  ...(await orig<typeof import("@/api/client")>()),
  api: async () => ({
    events: [
      { id: 2, at: "2026-12-01T10:00:00Z", kind: "login_failed", principal_id: "sam", actor_id: null, ip: null, detail: { reason: "disabled" } },
      { id: 1, at: "2026-12-01T09:00:00Z", kind: "logout", principal_id: "lena", actor_id: null, ip: null, detail: null },
    ],
  }),
}));

afterEach(cleanup);

describe("event log", () => {
  it("narrows the loaded rows by words and by kind, and opens details per row", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <AuthEvents />
      </QueryClientProvider>,
    );
    await screen.findByText("Signed out");
    const text = screen.getByLabelText("Filter by text");
    fireEvent.change(text, { target: { value: "sign-in failed" } });
    expect(screen.queryByText("Signed out")).toBeNull();
    fireEvent.change(text, { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "logout" } });
    expect(screen.queryByText("Sign-in failed")).toBeNull();
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "" } });
    expect(screen.queryByText("reason")).toBeNull();
    fireEvent.click(screen.getAllByRole("button", { name: "Details" })[0]!);
    expect(screen.getByText("reason")).toBeTruthy();
  });
});
