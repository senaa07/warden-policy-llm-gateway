import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, expect, it, vi } from "vitest";
import { RunView } from "./RunView";
import { badgeFor, mergeEvents, workingText } from "./events";
import type { RunEvent } from "./events";
import { RunTimeline } from "./RunTimeline";
import { progressSteps, stepName, stepWord } from "./progress";
import { labelLines, schemaRows } from "@/pages/admin/toolView";
import { CODE_TEXT, agoText, classifyRevealed, codeText, parseSources, queueText, readersText, sourceLabel } from "./format";

function ev(seq: number, over: Partial<RunEvent> = {}): RunEvent {
  return {
    seq,
    at: "2026-12-17T00:00:00+00:00",
    kind: "step_decided",
    tool: null,
    decision: null,
    code: null,
    message: null,
    refs: [],
    approval_id: null,
    ...over,
  };
}

const view = vi.hoisted(() => ({ confirm: false }));
vi.mock("@/auth/session", () => ({ useSession: () => ({ hasRole: () => false }) }));
vi.mock("./useRunEvents", () => ({ useRunEvents: () => ({ events: [], ended: true, error: null }) }));
vi.mock("@/api/client", async (orig) => ({
  ...(await orig<typeof import("@/api/client")>()),
  api: async () => ({
    run_id: "run_0123456789abcdef",
    status: "failed",
    error_code: "LLM_CONFIDENTIALITY_EXCEEDED",
    plan_tools: [],
    answer_parts: [],
    approvals: [],
    cached: false,
    can_confirm_restricted: view.confirm,
  }),
}));

describe("restricted confirmation", () => {
  const show = (confirm: boolean, handler?: () => void) => {
    view.confirm = confirm;
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <RunView runId="run_0123456789abcdef" onConfirmRestricted={handler} />
      </QueryClientProvider>,
    );
  };
  it("shows the button only when the server allows it and the question is known", async () => {
    const on = vi.fn();
    show(true, on);
    (await screen.findByRole("button", { name: "Read restricted data with the local model" })).click();
    expect(on).toHaveBeenCalledOnce();
    expect(screen.getByText(/the read is recorded/)).toBeTruthy();
  });
  it("hides it otherwise", async () => {
    show(false, () => {});
    await screen.findByText("failed");
    expect(screen.queryByRole("button", { name: /restricted/ })).toBeNull();
  });
  it("hides it after a reload, when the question is not known", async () => {
    show(true);
    await screen.findByText("failed");
    expect(screen.queryByRole("button", { name: /restricted/ })).toBeNull();
  });
});

describe("run timeline", () => {
  it("renders hostile text as text", () => {
    const hostile = '<img src=x onerror=alert(1)>';
    const { container } = render(
      <RunTimeline events={[ev(1, { message: hostile, tool: "<b>t</b>" })]} />,
    );
    expect(screen.getByText(hostile)).toBeTruthy();
    expect(container.querySelector("img, b")).toBeNull();
  });

  it("badges", () => {
    const text = (e: RunEvent) => badgeFor(e).text;
    const denied = text(ev(1, { decision: "blocked", code: "SINK_UNTRUSTED" }));
    expect(denied).toContain("denied");
    expect(denied).toContain("SINK_UNTRUSTED");
    expect(text(ev(2, { kind: "approval_requested", decision: "pending" }))).toBe(
      "waiting approval",
    );
    expect(text(ev(3, { decision: "pending_approval" }))).toBe("waiting approval");
    expect(text(ev(4, { kind: "approval_decided", decision: "approved" }))).toBe("approved");
    expect(text(ev(5, { kind: "approval_decided", decision: "rejected" }))).toBe("rejected");
    expect(text(ev(6, { decision: "allowed" }))).toBe("allowed");
    expect(text(ev(7, { kind: "step_result", decision: "failed", code: "TOOL_ERROR" }))).toBe(
      "failed TOOL_ERROR",
    );
    expect(text(ev(8, { kind: "run_ended", decision: "halted", code: "STEP_DENIED" }))).toBe(
      "halted STEP_DENIED",
    );
  });

  it("merge dedups replay", () => {
    const [e1, e2] = [ev(1), ev(2)];
    expect(mergeEvents([e1, e2], e2)).toHaveLength(2);
    expect(mergeEvents([e2], e1).map((e) => e.seq)).toEqual([1, 2]);
  });

  it("parses only strict rag.search source arrays", () => {
    const ok = '[{"value_id":"v_1","title":"Refund policy","uri":"rag://policy/refund-policy.md"}]';
    expect(parseSources(ok)).toEqual([{ title: "Refund policy", uri: "rag://policy/refund-policy.md" }]);
    expect(parseSources("[]")).toEqual([]);
    for (const bad of ["not json", '{"title":"a","uri":"b"}', '[{"title":"a"}]', '[{"title":1,"uri":"b"}]', '["x"]', "[null]", "[[]]"])
      expect(parseSources(bad)).toBeNull();
  });

  it("classifies revealed content", () => {
    const t = (text: string) => ({ kind: "text", text });
    expect(classifyRevealed('{"answer":"20 weeks"}')).toEqual(t("20 weeks"));
    expect(classifyRevealed('{"n":3}')).toEqual(t("3"));
    expect(classifyRevealed('{"ok":false}')).toEqual(t("false"));
    expect(classifyRevealed('"hi"')).toEqual(t("hi"));
    expect(classifyRevealed("42")).toEqual(t("42"));
    expect(classifyRevealed("plain words")).toEqual(t("plain words"));
    expect(classifyRevealed("[1,2]")).toEqual(t("[1,2]"));
    expect(classifyRevealed('{"a":"x","b":{"c":1}}')).toEqual({
      kind: "fields",
      fields: [
        { key: "a", value: "x" },
        { key: "b", value: '{"c":1}' },
      ],
    });
    expect(classifyRevealed('{"a":{"c":1}}')).toEqual({ kind: "fields", fields: [{ key: "a", value: '{"c":1}' }] });
    expect(classifyRevealed('[{"title":"T","uri":"rag://policy/r.md"}]').kind).toBe("sources");
    expect(sourceLabel("rag://policy/refund-policy.md")).toBe("policy · refund-policy.md");
    expect(sourceLabel("https://x.test/a")).toBe("https://x.test/a");
  });
});

describe("tool definition view helpers", () => {
  it("schema rows and label lines, with fallbacks", () => {
    expect(
      schemaRows({
        type: "object",
        required: ["to"],
        properties: { to: { type: "string", description: "who" }, n: { type: ["integer", "null"] } },
      }),
    ).toEqual([
      { name: "to", type: "string", required: true, description: "who" },
      { name: "n", type: "integer | null", required: false, description: "" },
    ]);
    expect(schemaRows("x")).toBeNull();
    const lines = labelLines({
      tool: {
        Risk: "low",
        Output: {
          Readers: ["group:hr"],
          Confidentiality: "internal",
          Integrity: "untrusted",
          Fields: { national_id: { Forbidden: true } },
        },
        Sinks: [{ param: "to", kind: "recipient" }],
      },
    });
    expect(lines).toContain("Output readers: group:hr");
    expect(lines).toContain("Field national_id: blocked, never stored");
    expect(lines).toContain("Sinks: to (recipient)");
    expect(labelLines({ server: null, tool: null })).toBeNull();
  });
});

describe("queue and saved answer texts", () => {
  it("a waiting run shows no place in line", () => {
    expect(queueText()).toBe("Waiting to start.");
  });

  it("a list of records is a table with text cells, one record is a field list", () => {
    const c = classifyRevealed('[{"id":"m-1","subject":"<b>Hi</b>"},{"id":"m-2","from":"a@x.test"}]');
    expect(c).toMatchObject({
      kind: "table",
      table: { columns: ["id", "subject", "from"] },
    });
    const rows = c.kind === "table" ? c.table.rows.map((r) => r.map((x) => x?.text ?? "")) : [];
    expect(rows).toEqual([["m-1", "<b>Hi</b>", ""], ["m-2", "", "a@x.test"]]);
    expect(classifyRevealed('{"a":1,"b":"x"}').kind).toBe("fields");
  });

  it("the codes named in the spec have a sentence", () => {
    for (const c of ["RECIPIENT_NOT_IN_REQUEST", "TOOL_OUTCOME_UNKNOWN", "READER_DENIED", "RUN_TIMEOUT", "STEP_FAILED", "STEP_ALREADY_USED", "CAPABILITY_REVOKED"])
      expect(codeText(c)).toBeTruthy();
    expect(codeText("RECIPIENT_NOT_IN_REQUEST")).toBe("The address was not in your question, so someone must approve it first.");
  });

  // codes 502, 504, 507 and 520 (docs/result-codes.md): the action ran or may have run
  it("tells to check before trying again wherever an action may have run", () => {
    const unclear = [
      "OUTCOME_UNKNOWN", "TOOL_OUTCOME_UNKNOWN", "SANDBOX_TIMEOUT", "EXECUTION_INTERRUPTED",
      "EXTERNAL_RESULT_TIMEOUT", "EXECUTION_FAILED", "RUN_TIMEOUT", "RUN_CANCELLED",
      "TOOL_ERROR", "TOOL_REPLY_LOST", "FIREWALL_REPLY_LOST", "FIREWALL_ERROR", "BACKEND_ERROR",
      "BACKEND_UNAVAILABLE", "WORKER_LOST", "RESULT_NOT_SAVED", "OUTPUT_SHAPE_MISMATCH",
    ];
    for (const c of unclear) expect(codeText(c), c).toMatch(/check/i);
    // only these can never follow an action: every other "again" comes with a check
    const beforeAnyAction = [
      "QUEUE_FULL", "RUN_EXPIRED", "RUN_LIMIT", "RESTRICTED_REFUSED", "QUESTION_UNREADABLE",
      "NO_SKILL_MATCH", "PLAN_INVALID", "PLANNER_FAILED", "SERVICE_STARTING", "STARTING",
      "STEP_ALREADY_USED", "TOOL_CHANGED", "TOOL_DEFINITION_CHANGED", "UNAUTHENTICATED",
    ];
    for (const [c, text] of Object.entries(CODE_TEXT))
      if (!beforeAnyAction.includes(c) && /again/i.test(text)) expect(text, c).toMatch(/check/i);
  });

  it("age of a saved answer, also with a clock that is off", () => {
    const now = Date.parse("2026-12-19T12:00:00Z");
    expect(agoText("2026-12-19T11:48:00Z", now)).toBe("12 minutes ago");
    expect(agoText("2026-12-19T11:00:00Z", now)).toBe("1 hour ago");
    expect(agoText("2026-12-19T12:00:30Z", now)).toBe("just now"); // the clock is behind the server
    expect(agoText(null, now)).toBe("earlier");
  });

  it("plain words for the codes, suffix ignored", () => {
    for (const c of ["QUEUE_FULL", "QUEUE_USER_LIMIT", "RUN_CANCELLED", "RUN_EXPIRED", "RUN_LIMIT", "USER_DISABLED", "QUESTION_UNREADABLE"])
      expect(codeText(c)).toBeTruthy();
    expect(codeText("RESOURCE_GROUP_REQUIRED:slack.read_channel")).toContain("can't read");
    expect(codeText("SOMETHING_ELSE")).toBeUndefined();
  });
});

describe("what the run is doing now", () => {
  it("names the step from the newest working event, tool name only, and keeps it out of the timeline", () => {
    const plan = ev(1, { kind: "working", decision: "plan" });
    const call = ev(3, { kind: "working", decision: "call", tool: "mail.send" });
    const read = ev(5, { kind: "working", decision: "extract" });
    expect(workingText([])).toBeNull();
    expect(workingText([plan])).toBe("Planning");
    expect(workingText([plan, ev(2), call])).toBe("Checking and calling mail.send");
    expect(workingText([plan, call, read])).toBe("Reading the result");
    expect(workingText(mergeEvents([plan, call], call))).toBe("Checking and calling mail.send"); // a replay shows once
    render(<RunTimeline events={[plan, call]} />);
    expect(screen.queryByText("working")).toBeNull();
    expect(screen.getByText("No events yet.")).toBeTruthy();
  });
});

describe("live progress", () => {
  const planTools = ["mail.search", "mail.send"];
  const rows = (events: RunEvent[], over = {}) =>
    progressSteps({ events, planTools, status: "running", ended: false, answered: false, ...over }).map(
      (s) => `${stepName(s)}: ${stepWord(s, false)}`,
    );
  const call = (seq: number, tool: string) => ev(seq, { kind: "working", decision: "call", tool });
  const done = (seq: number, tool: string) => ev(seq, { kind: "step_result", tool, decision: "succeeded" });

  it("follows the events through the planned tools and invents nothing", () => {
    expect(rows([], { status: "queued" })).toEqual([]);
    expect(rows([ev(1, { kind: "working", decision: "plan" })], { planTools: [] })).toEqual([
      "Planning: running",
    ]);
    const first = [ev(1, { kind: "plan" }), call(2, "mail.search")];
    expect(rows(first).slice(1, 3)).toEqual(["mail.search: checking", "mail.send: planned"]);
    const read = [...first, done(3, "mail.search"), ev(4, { kind: "working", decision: "extract" })];
    expect(rows(read)[1]).toBe("mail.search: reading the result");
    // after the last tool, reading belongs to the answer: no row goes back
    expect(rows(read, { planTools: ["mail.search"] }).slice(1)).toEqual([
      "mail.search: done",
      "Writing the answer: reading the result",
    ]);
    const waits = [...read, call(5, "mail.send"), ev(6, { tool: "mail.send", decision: "pending_approval" })];
    expect(rows(waits).slice(1, 3)).toEqual(["mail.search: done", "mail.send: waiting for approval"]);
    const approved = [...waits, ev(7, { kind: "approval_decided", tool: "mail.send", decision: "approved" })];
    expect(rows([...approved, call(8, "mail.send"), done(9, "mail.send")]).slice(2)).toEqual([
      "mail.send: done",
      "Writing the answer: running",
    ]);
  });

  it("says what was denied and what did not run, and lists a repeated call once more", () => {
    const denied = [call(1, "mail.search"), ev(2, { tool: "mail.search", decision: "blocked", code: "GROUP_REQUIRED" })];
    expect(rows(denied, { status: "failed", ended: true })).toEqual([
      "Planning: done",
      "mail.search: denied GROUP_REQUIRED",
      "mail.send: not run",
      "Writing the answer: not run",
    ]);
    const twice = [call(1, "mail.search"), done(2, "mail.search"), call(3, "mail.search")];
    expect(rows(twice, { planTools: ["mail.search"] })).toEqual([
      "Planning: done",
      "mail.search: done",
      "mail.search: checking",
      "Writing the answer: planned",
    ]);
  });
});

describe("readersText", () => {
  it("reads clauses as words and never shows the encoding", () => {
    expect(readersText(["&group:finance|priya", "&group:hr"])).toBe("group:finance or priya, and group:hr");
    expect(readersText(["group:hr", "priya"])).toBe("group:hr, priya");
    for (const r of [undefined, [], ["&group:hr", "priya"], ["&public"], ["&"], ["a|b"]]) {
      expect(readersText(r)).toBe("none");
    }
  });
});
