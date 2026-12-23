// The live progress of a run, derived only from what the server said: its status, the planned tool
// names and the events. Nothing is invented: no percentages, and a tool row exists only when the
// plan or an event names it.
import type { RunEvent } from "@/runs/events";

export type StepState =
  | "planned"
  | "checking"
  | "running"
  | "waiting"
  | "done"
  | "denied"
  | "failed"
  | "skipped";

export interface Step {
  kind: "plan" | "tool" | "answer";
  tool: string | null;
  state: StepState;
  code: string | null;
  since: string | null; // when the current state began, from the event's own time
  approved: boolean;
  reading: boolean; // the result is being read
}

export interface ProgressInput {
  events: RunEvent[];
  planTools: string[];
  status: string;
  ended: boolean;
  answered: boolean; // the answer is there
}

const step = (kind: Step["kind"], state: StepState, tool: string | null = null): Step => ({
  kind,
  tool,
  state,
  code: null,
  since: null,
  approved: false,
  reading: false,
});

const OPEN = new Set<StepState>(["checking", "running", "waiting"]);

export function progressSteps({ events, planTools, status, ended, answered }: ProgressInput): Step[] {
  // a waiting run has no step yet; its one line says so
  if (status === "queued" && events.length === 0) return [];

  const plan = step("plan", "planned");
  const answer = step("answer", "planned");
  const tools = planTools.map((t) => step("tool", "planned", t));
  let current: Step | undefined; // the tool step the newest tool event was about
  let reading: Step | undefined;
  let last: string | null = null;

  const set = (s: Step, state: StepState, at: string, code: string | null = null) => {
    if (s.state !== state) s.since = at;
    s.state = state;
    s.code = code;
  };
  // Calls run one after another, in the plan's order: the open step of this tool, else the next
  // planned one, else one the plan did not list (a step repeated for every item of a list).
  const row = (tool: string): Step => {
    const found =
      tools.find((s) => s.tool === tool && OPEN.has(s.state)) ??
      tools.find((s) => s.tool === tool && s.state === "planned");
    if (found) return found;
    const added = step("tool", "planned", tool);
    tools.push(added);
    return added;
  };

  const toolsDone = () => tools.length > 0 && tools.every((s) => s.state === "done");

  for (const e of events) {
    last = e.at;
    if (reading) reading = void (reading.reading = false);
    if (e.kind === "working" && e.decision === "plan") set(plan, "running", e.at);
    else if (plan.state !== "done" && e.kind !== "run_ended") set(plan, "done", e.at);

    if (e.kind === "working" && e.decision === "extract") {
      // once every tool is done, reading is part of writing the answer: no row goes back
      const from = current && !toolsDone() ? current : answer;
      from.reading = true;
      from.since = e.at;
      reading = from;
    } else if (e.tool !== null) {
      current = row(e.tool);
      if (e.kind === "working") set(current, "checking", e.at);
      else if (e.kind === "step_decided") {
        if (e.decision === "allowed") set(current, "running", e.at);
        else if (e.decision === "blocked") set(current, "denied", e.at, e.code);
        else set(current, "waiting", e.at, e.code);
      } else if (e.kind === "step_result") {
        set(current, e.decision === "failed" ? "failed" : "done", e.at, e.code);
      } else if (e.kind === "approval_requested") set(current, "waiting", e.at, current.code);
      else if (e.kind === "approval_decided") {
        if (e.decision === "approved") {
          current.approved = true;
          set(current, "checking", e.at);
        } else set(current, "denied", e.at);
      }
    } else if (e.kind === "answer") set(answer, "done", e.at);
  }

  const over = ended || status === "completed" || status === "failed" || status === "halted";
  if (over) {
    // what never got an end of its own did not happen, or stopped with the run
    for (const s of [plan, ...tools]) {
      s.reading = false;
      if (OPEN.has(s.state)) s.state = status === "completed" ? "done" : "failed";
      else if (s.state === "planned") s.state = "skipped";
    }
    answer.reading = false;
    if (answered || answer.state === "done") answer.state = "done";
    else answer.state = "skipped";
    if (plan.state === "skipped" && (status === "completed" || tools.some((s) => s.state !== "skipped")))
      plan.state = "done";
  } else {
    // without events (yet): a known plan, or a run that waits for a decision, was planned
    if (plan.state === "planned")
      set(plan, tools.length > 0 || status === "waiting_approval" ? "done" : "running", last ?? "");
    // the plan is there and every tool of it is done: what is left is writing the answer
    if (answer.state === "done") set(answer, "running", answer.since ?? "");
    else if (answer.reading || toolsDone()) set(answer, "running", last ?? "");
  }
  // until the tools are known the answer has no row, so the planned steps never push it down
  if (tools.length === 0 && answer.state === "planned" && !answer.reading) return [plan];
  // a run that ended well without an answer (details are asked for) had none to write
  return status === "completed" && answer.state === "skipped" ? [plan, ...tools] : [plan, ...tools, answer];
}

const WORDS: Record<StepState, string> = {
  planned: "planned",
  checking: "checking",
  running: "running",
  waiting: "waiting for approval",
  done: "done",
  denied: "denied",
  failed: "failed",
  skipped: "not run",
};

export function stepName(s: Step): string {
  if (s.kind === "plan") return "Planning";
  if (s.kind === "answer") return "Writing the answer";
  return s.tool ?? "Tool";
}

// The word next to a step. Codes keep the exact form of the timeline ("denied CODE").
export function stepWord(s: Step, ownConfirmation: boolean): string {
  if (s.reading) return "reading the result";
  if (s.state === "waiting" && ownConfirmation) return "waiting for your confirmation";
  if (s.state === "denied" || s.state === "failed")
    return s.code ? `${WORDS[s.state]} ${s.code}` : WORDS[s.state];
  return WORDS[s.state];
}
