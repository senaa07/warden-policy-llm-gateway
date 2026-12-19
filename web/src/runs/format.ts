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
