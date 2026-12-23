// Run events exactly as the api sends them (sse.py frame(), views.py _event()).

export interface Ref {
  value_id: string;
  label: string;
  integrity: string;
  confidentiality: string;
  readers: string[];
}

export const EVENT_KINDS = [
  "plan",
  "step_decided",
  "step_result",
  "approval_requested",
  "approval_decided",
  "answer",
  "run_ended",
  "working",
] as const;

export type EventKind = (typeof EVENT_KINDS)[number];

export interface RunEvent {
  seq: number;
  at: string;
  kind: EventKind;
  tool: string | null;
  decision: string | null;
  code: string | null;
  message: string | null;
  refs: Ref[];
  approval_id: string | null;
}

// What a running run is doing now, from its newest `working` event (a tool's name only, never an
// argument). A step that was tried again wrote its event once, so it shows once.
export function workingText(events: RunEvent[]): string | null {
  const w = [...events].reverse().find((e) => e.kind === "working");
  if (!w) return null;
  if (w.decision === "plan") return "Planning";
  if (w.decision === "extract") return "Reading the result";
  if (w.decision === "call") return w.tool ? `Checking and calling ${w.tool}` : "Checking and calling a tool";
  return null;
}

// A run is over only with a final status: `ended_at` alone can be set before the status is.
export const isFinal = (status: string | undefined): boolean =>
  status === "completed" || status === "failed" || status === "halted";

export type BadgeVariant = "default" | "secondary" | "destructive" | "outline";

// Sorted by seq; a seq already present is dropped (the replay after a reconnect).
export function mergeEvents(prev: RunEvent[], next: RunEvent): RunEvent[] {
  if (prev.some((e) => e.seq === next.seq)) return prev;
  return [...prev, next].sort((a, b) => a.seq - b.seq);
}

const withCode = (text: string, code: string | null) => (code ? `${text} ${code}` : text);

export function badgeFor(e: RunEvent): { text: string; variant: BadgeVariant } {
  const d = e.decision;
  switch (e.kind) {
    case "step_decided":
      if (d === "allowed") return { text: "allowed", variant: "secondary" };
      if (d === "blocked") return { text: withCode("denied", e.code), variant: "destructive" };
      if (d === "pending_approval" || d === "pending")
        return { text: "waiting approval", variant: "outline" };
      break;
    case "approval_requested":
      if (d === "pending_approval" || d === "pending")
        return { text: "waiting approval", variant: "outline" };
      break;
    case "approval_decided":
      if (d === "approved") return { text: "approved", variant: "secondary" };
      if (d === "rejected") return { text: "rejected", variant: "destructive" };
      if (d === "expired") return { text: "expired", variant: "outline" };
      break;
    case "step_result":
      if (d === "failed") return { text: withCode("failed", e.code), variant: "destructive" };
      break;
    case "run_ended":
      return {
        text: withCode(d ?? "ended", e.code),
        variant: d === "completed" ? "secondary" : "destructive",
      };
  }
  return { text: d ?? e.kind, variant: "outline" };
}

function isRef(x: unknown): x is Ref {
  if (!x || typeof x !== "object") return false;
  const r = x as Record<string, unknown>;
  return (
    typeof r.value_id === "string" &&
    typeof r.label === "string" &&
    typeof r.integrity === "string" &&
    typeof r.confidentiality === "string" &&
    Array.isArray(r.readers) &&
    r.readers.every((v) => typeof v === "string")
  );
}

// A frame is only used when it has the shape the timeline reads; anything else is ignored.
export function parseEvent(raw: string): RunEvent | null {
  try {
    const v: unknown = JSON.parse(raw);
    if (!v || typeof v !== "object") return null;
    const o = v as Record<string, unknown>;
    if (typeof o.seq !== "number" || !Number.isInteger(o.seq)) return null;
    if (!EVENT_KINDS.includes(o.kind as EventKind)) return null;
    const str = (x: unknown) => (typeof x === "string" ? x : null);
    return {
      seq: o.seq,
      at: str(o.at) ?? "",
      kind: o.kind as EventKind,
      tool: str(o.tool),
      decision: str(o.decision),
      code: str(o.code),
      message: str(o.message),
      refs: Array.isArray(o.refs) ? o.refs.filter(isRef) : [],
      approval_id: str(o.approval_id),
    };
  } catch {
    return null;
  }
}
