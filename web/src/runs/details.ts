import type { MissingDetail } from "@/api/types";

export const QUERY_MAX = 2000; // runs_routes.py QUERY_MAX

export const labelOf = (m: MissingDetail) => m.label || m.arg.replace(/_/g, " ");

// Contract: the original question plus one `Label: value` line per value. A value never brings its
// own line break, so it cannot pose as a second line.
export function nextQuestion(question: string, items: MissingDetail[], values: string[]): string {
  const lines = items.map((m, i) => {
    let v = (values[i] ?? "").replace(/[\r\n\u2028\u2029]+/g, " ").trim();
    if (inputFor(m.arg).type === "datetime-local") v = v.replace("T", " ");
    return `${labelOf(m)}: ${v}`;
  });
  return [question, ...lines].join("\n");
}

export function inputFor(arg: string): { type: string; inputMode?: "decimal" } {
  if (arg === "amount") return { type: "text", inputMode: "decimal" };
  if (arg === "to" || arg.includes("email")) return { type: "email" };
  if (arg === "start" || arg === "end" || arg.endsWith("time")) return { type: "datetime-local" };
  if (arg.endsWith("date")) return { type: "date" };
  return { type: "text" };
}
