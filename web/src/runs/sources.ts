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
