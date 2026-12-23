// A program's printed output, split into text and tables. Both JSON and what Python prints for
// dicts, lists and tuples are read, as data only (no eval). Anything doubtful stays text.

const MAX_CHARS = 100_000;
const MAX_ROWS = 1000;
const MAX_COLUMNS = 50; // a wide table scrolls; over this the content stays text
const MAX_DEPTH = 8;
const MAX_FAILS = 50; // failed starts, so hostile output cannot make the parser quadratic

// A number keeps its source text: it is never converted, so it is never rounded.
export type Cell = { kind: "string" | "number" | "word"; text: string };
// `named`: a dict's "Name"/"Value" rows, so each row's name says what its number is.
export type TableData = { columns: string[]; rows: (Cell | undefined)[][]; named?: boolean };
export type Segment = { kind: "text"; text: string } | { kind: "table"; table: TableData };

type Node = Cell | { kind: "list"; items: Node[] } | { kind: "object"; entries: [string, Node][] };

const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.])/y;
const WORD = /(?:True|False|None|true|false|null)(?!\w)/y;
const ESCAPES: Record<string, string> = {
  "\\": "\\",
  "'": "'",
  '"': '"',
  "/": "/",
  n: "\n",
  t: "\t",
  r: "\r",
  b: "\b",
  f: "\f",
};
const HEX_LENGTH: Record<string, number> = { x: 2, u: 4, U: 8 };

const fail = (): never => {
  throw new SyntaxError("not plain data");
};

// One value starting at `from`; returns it with the position after it.
function readValue(s: string, from: number): [Node, number] {
  let i = from;
  const space = () => {
    while (" \t\r\n".includes(s[i] ?? "x")) i++;
  };
  const token = (re: RegExp): string | undefined => {
    re.lastIndex = i;
    const m = re.exec(s)?.[0];
    if (m !== undefined) i += m.length;
    return m;
  };
  const string = (): string => {
    const quote = s[i++];
    let out = "";
    for (;;) {
      const c = s[i++];
      if (c === undefined || c === "\n") return fail();
      if (c === quote) return out;
      if (c !== "\\") {
        out += c;
        continue;
      }
      const e = s[i++] ?? "";
      const n = HEX_LENGTH[e];
      if (n === undefined) out += ESCAPES[e] ?? fail();
      else {
        const hex = s.slice(i, i + n);
        const code = parseInt(hex, 16);
        if (hex.length !== n || !/^[0-9a-fA-F]+$/.test(hex) || code > 0x10ffff) return fail();
        out += String.fromCodePoint(code);
        i += n;
      }
    }
  };
  // Comma-separated items up to `close`; a trailing comma is what Python prints for (1,).
  const items = (close: string, item: () => void) => {
    i++;
    for (;;) {
      space();
      if (s[i] === close) break;
      item();
      space();
      if (s[i] === ",") i++;
      else if (s[i] !== close) fail();
    }
    i++;
  };
  const value = (depth: number): Node => {
    if (depth > MAX_DEPTH) return fail();
    space();
    const c = s[i];
    if (c === "{") {
      const entries: [string, Node][] = [];
      const seen = new Set<string>();
      items("}", () => {
        const key = value(depth + 1);
        if (key.kind !== "string" && key.kind !== "number") return fail();
        if (seen.has(key.text)) return fail(); // one of the two values would be lost
        seen.add(key.text);
        space();
        if (s[i++] !== ":") return fail();
        entries.push([key.text, value(depth + 1)]);
      });
      return { kind: "object", entries };
    }
    if (c === "[" || c === "(") {
      const list: Node[] = [];
      items(c === "[" ? "]" : ")", () => list.push(value(depth + 1)));
      return { kind: "list", items: list };
    }
    if (c === '"' || c === "'") return { kind: "string", text: string() };
    const number = token(NUMBER);
    if (number !== undefined) return { kind: "number", text: number };
    const word = token(WORD);
    return word === undefined ? fail() : { kind: "word", text: word };
  };
  return [value(0), i];
}

const isCell = (n: Node): n is Cell => n.kind !== "list" && n.kind !== "object";

// Only shapes that fit a table with nothing left out; every other shape is null.
function toTable(node: Node): TableData | null {
  if (node.kind === "object") {
    const rows: Cell[][] = [];
    for (const [key, v] of node.entries) {
      if (!isCell(v)) return null;
      rows.push([{ kind: "string", text: key }, v]);
    }
    return rows.length > 0 && rows.length <= MAX_ROWS
      ? { columns: ["Name", "Value"], rows, named: true }
      : null;
  }
  if (node.kind !== "list") return null;
  const list = node.items;
  if (list.length === 0 || list.length > MAX_ROWS) return null;
  if (list.every(isCell)) return { columns: ["Value"], rows: list.map((v) => [v]) };
  if (list.every((v) => v.kind === "object")) {
    const columns = new Set<string>();
    const records = list.map((v) => new Map(v.entries));
    for (const r of records) {
      for (const [k, v] of r) {
        if (!isCell(v)) return null;
        columns.add(k);
      }
      if (columns.size > MAX_COLUMNS) return null;
    }
    if (columns.size === 0) return null;
    const names = [...columns];
    return { columns: names, rows: records.map((r) => names.map((k) => r.get(k) as Cell)) };
  }
  const width = list[0]?.kind === "list" ? list[0].items.length : 0;
  if (width === 0 || width > MAX_COLUMNS) return null;
  const rows: Cell[][] = [];
  for (const v of list) {
    if (v.kind !== "list" || v.items.length !== width || !v.items.every(isCell)) return null;
    rows.push(v.items as Cell[]);
  }
  return { columns: rows[0]!.map((_, i) => `Column ${i + 1}`), rows };
}

function jsonCell(v: unknown): Cell {
  if (v === null) return { kind: "word", text: "" };
  if (typeof v === "number") return { kind: "number", text: String(v) };
  if (typeof v === "boolean") return { kind: "word", text: String(v) };
  return { kind: "string", text: typeof v === "string" ? v : JSON.stringify(v) };
}

// A tool result's list of records (parsed JSON): a nested value is its JSON text, null is empty.
export function recordsTable(v: unknown): TableData | null {
  if (!Array.isArray(v)) return null;
  const items: Node[] = [];
  for (const r of v) {
    if (typeof r !== "object" || r === null || Array.isArray(r)) return null;
    items.push({ kind: "object", entries: Object.entries(r).map(([k, x]) => [k, jsonCell(x)]) });
  }
  return toTable({ kind: "list", items });
}

// Data is looked for only where a line starts with a bracket, and must end its line.
export function splitOutput(output: string): Segment[] {
  if (output === "") return [];
  const whole: Segment[] = [{ kind: "text", text: output }];
  if (output.length > MAX_CHARS) return whole;
  const segments: Segment[] = [];
  const rest = /[ \t\r]*(?:\n|$)/y;
  let textFrom = 0;
  let fails = 0;
  const pushText = (to: number) => {
    const text = output.slice(textFrom, to).replace(/^\n+|\s+$/g, "");
    if (text !== "") segments.push({ kind: "text", text });
  };
  for (let start = 0; start < output.length && fails < MAX_FAILS; ) {
    let next = output.indexOf("\n", start) + 1 || output.length;
    if ("{[(".includes(output[start]!)) {
      try {
        const [node, end] = readValue(output, start);
        rest.lastIndex = end;
        const table = rest.test(output) ? toTable(node) : null;
        if (table) {
          pushText(start);
          segments.push({ kind: "table", table });
          textFrom = next = rest.lastIndex;
        } else fails++;
      } catch (e) {
        if (!(e instanceof SyntaxError)) throw e;
        fails++;
      }
    }
    start = next;
  }
  if (segments.length === 0) return whole;
  pushText(output.length);
  return segments;
}

const PLAIN = /^(-?)(\d+)(?:\.(\d+))?$/;
const MAX_PADDING = 4;

// One column's numbers, written alike: the same decimals (only zeros are added or dropped) and
// thousands separators. Integers below 10000 stay as they are, so a year is not "2,026".
// `keepIntegers`: the numbers are of different kinds, so an integer never gets decimals.
export function formatNumbers(texts: string[], keepIntegers = false): string[] {
  const parts = texts.map((t) => PLAIN.exec(t));
  const fraction = (p: RegExpExecArray) => (p[3] ?? "").replace(/0+$/, "");
  const decimals = Math.max(0, ...parts.map((p) => (p ? fraction(p).length : 0)));
  const group = parts.some((p) => p && (p[3] !== undefined || p[2]!.length > 4));
  return texts.map((text, i) => {
    const p = parts[i];
    if (!p) return text.replace(/^-/, "−"); // exponent form: left as written
    const [, sign, int] = p;
    const whole = group ? int!.replace(/\B(?=(\d{3})+$)/g, ",") : int!;
    const asWritten = decimals > MAX_PADDING || (keepIntegers && p[3] === undefined);
    const frac = asWritten ? fraction(p) : fraction(p).padEnd(decimals, "0");
    return (sign ? "−" : "") + whole + (frac ? `.${frac}` : "");
  });
}
