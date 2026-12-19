export type Source = { title: string; uri: string };

// A rag.search result: a JSON array whose every item is an object with string title and uri.
// Anything else returns null so the caller keeps plain text rendering.
export function parseSources(content: string): Source[] | null {
  let v: unknown;
  try {
    v = JSON.parse(content);
  } catch {
    return null;
  }
  if (!Array.isArray(v)) return null;
  const out: Source[] = [];
  for (const it of v) {
    if (typeof it !== "object" || it === null || Array.isArray(it)) return null;
    const { title, uri } = it as Record<string, unknown>;
    if (typeof title !== "string" || typeof uri !== "string") return null;
    out.push({ title, uri });
  }
  return out;
}

export type Revealed =
  | { kind: "sources"; items: Source[] }
  | { kind: "fields"; fields: { key: string; value: string }[] }
  | { kind: "text"; text: string };

// "rag://policy/refund-policy.md" -> "policy · refund-policy.md"; other schemes stay raw.
export function sourceLabel(uri: string): string {
  const m = /^rag:\/\/([^/]+)\/(.+)$/.exec(uri);
  return m ? `${m[1]} · ${m[2]}` : uri;
}

const asText = (v: unknown): string => (typeof v === "string" ? v : JSON.stringify(v));

// Decide how revealed content is shown. Every result is rendered as text by the caller.
export function classifyRevealed(content: string): Revealed {
  const sources = parseSources(content);
  if (sources) return { kind: "sources", items: sources };
  let v: unknown;
  try {
    v = JSON.parse(content);
  } catch {
    return { kind: "text", text: content };
  }
  if (typeof v === "string" || typeof v === "number") return { kind: "text", text: String(v) };
  if (typeof v === "object" && v !== null && !Array.isArray(v)) {
    const entries = Object.entries(v);
    if (entries.length === 0) return { kind: "text", text: content };
    if (entries.length === 1) {
      const only = entries[0]?.[1];
      if (typeof only === "string" || typeof only === "number" || typeof only === "boolean")
        return { kind: "text", text: String(only) };
    }
    return { kind: "fields", fields: entries.map(([key, val]) => ({ key, value: asText(val) })) };
  }
  return { kind: "text", text: content };
}

// Plain words for the codes a person can meet. Codes may carry a suffix ("CODE:tool"); only the
// part before ":" picks the text. Unknown codes are shown as they are by the caller.
const CODE_TEXT: Record<string, string> = {
  QUEUE_FULL: "Too many runs are waiting right now. Try again in a minute.",
  QUEUE_UNAVAILABLE: "The waiting line is not available right now. Try again shortly.",
  QUEUE_USER_LIMIT: "You already have several questions waiting. Let one finish or cancel one.",
  RUN_CANCELLED: "This run was cancelled before it started.",
  RUN_EXPIRED: "This question waited too long, so it was not run. Ask it again.",
  RUN_LIMIT: "You started too many runs recently. Try again later.",
  USER_DISABLED: "Your account is switched off, so this run did not start.",
  QUESTION_UNREADABLE: "The saved question could not be read. Ask it again.",
  RESOURCE_GROUP_REQUIRED: "You can't read this item, or it doesn't exist.",
};

export function codeText(code: string | null | undefined): string | undefined {
  return code ? CODE_TEXT[code.split(":")[0] ?? ""] : undefined;
}

// "12 minutes ago". A clock a little ahead of the server, or a very young answer, is "just now".
export function agoText(iso: string | null | undefined, now: number = Date.now()): string {
  const t = iso ? Date.parse(iso) : NaN;
  if (Number.isNaN(t)) return "earlier";
  const s = Math.floor((now - t) / 1000);
  if (s < 60) return "just now";
  const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"} ago`;
  if (s < 3600) return plural(Math.floor(s / 60), "minute");
  if (s < 86400) return plural(Math.floor(s / 3600), "hour");
  return plural(Math.floor(s / 86400), "day");
}

// The waiting line for a queued run. A null position (parked behind the same question, or no
// number from Redis) gets a plain line without a number.
export function queueText(position: number | null | undefined): string {
  return typeof position === "number" && position > 0
    ? `You are number ${position} in the queue.`
    : "Your run is waiting to start.";
}
