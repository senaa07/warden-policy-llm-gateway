// Pure helpers that turn a tool definition's JSON into plain rows for the Tools page.
export interface InputRow {
  name: string;
  type: string;
  required: boolean;
  description: string;
}

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

// null when the schema is not a plain object schema with properties (caller shows JSON text).
export function schemaRows(schema: unknown): InputRow[] | null {
  if (!isObj(schema) || !isObj(schema.properties)) return null;
  const req = Array.isArray(schema.required) ? schema.required : [];
  return Object.entries(schema.properties).map(([name, p]) => {
    const o = isObj(p) ? p : {};
    const t = o.type;
    return {
      name,
      type: Array.isArray(t) ? t.join(" | ") : typeof t === "string" ? t : "",
      required: req.includes(name),
      description: typeof o.description === "string" ? o.description : "",
    };
  });
}

// The stored annotation is {server:{...}, tool:{Risk,Output:{...},Sinks}}; keys may be any case.
function pick(o: unknown, key: string): unknown {
  if (!isObj(o)) return undefined;
  const k = Object.keys(o).find((x) => x.toLowerCase() === key);
  return k === undefined ? undefined : o[k];
}

const list = (v: unknown): string =>
  Array.isArray(v) && v.length > 0 ? v.map(String).join(", ") : "none";
const str = (v: unknown): string => (typeof v === "string" && v !== "" ? v : "unset");

// null when the annotation is not the expected shape (caller shows JSON text).
export function labelLines(annotation: unknown): string[] | null {
  const tool = pick(annotation, "tool");
  const out = pick(tool, "output");
  if (!isObj(tool) || !isObj(out)) return null;
  const lines = [
    `Output readers: ${list(pick(out, "readers"))}`,
    `Output confidentiality: ${str(pick(out, "confidentiality"))}`,
    `Output integrity: ${str(pick(out, "integrity"))}`,
    `Risk: ${str(pick(tool, "risk"))}`,
  ];
  const sinks = pick(tool, "sinks");
  lines.push(
    `Sinks: ${
      Array.isArray(sinks) && sinks.length > 0
        ? sinks
            .map((s) => {
              const need = pick(s, "requires_integrity");
              return `${str(pick(s, "param"))} (${str(pick(s, "kind"))}${need ? `, needs ${String(need)}` : ""})`;
            })
            .join(", ")
        : "none"
    }`,
  );
  const fields = pick(out, "fields");
  if (isObj(fields)) {
    for (const [name, f] of Object.entries(fields)) {
      if (pick(f, "forbidden") === true) {
        lines.push(`Field ${name}: blocked, never stored`);
        continue;
      }
      const parts = [
        `confidentiality ${str(pick(f, "confidentiality"))}`,
        `integrity ${str(pick(f, "integrity"))}`,
        `readers ${list(pick(f, "readers"))}`,
        `tags ${list(pick(f, "tags"))}`,
      ];
      lines.push(`Field ${name}: ${parts.join("; ")}`);
    }
  }
  return lines;
}

export function compactJson(v: unknown): string {
  return JSON.stringify(v ?? null);
}
