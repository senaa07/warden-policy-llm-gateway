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
  | { kind: "table"; columns: string[]; rows: string[][] }
  | { kind: "text"; text: string };

// "rag://policy/refund-policy.md" -> "policy · refund-policy.md"; other schemes stay raw.
export function sourceLabel(uri: string): string {
  const m = /^rag:\/\/([^/]+)\/(.+)$/.exec(uri);
  return m ? `${m[1]} · ${m[2]}` : uri;
}

const asText = (v: unknown): string => (typeof v === "string" ? v : JSON.stringify(v));

// A non-empty list of records (objects) becomes columns and rows; every cell is plain text.
function asTable(v: unknown): { columns: string[]; rows: string[][] } | null {
  if (!Array.isArray(v) || v.length === 0 || v.length > 200) return null;
  const columns: string[] = [];
  for (const it of v) {
    if (typeof it !== "object" || it === null || Array.isArray(it)) return null;
    for (const k of Object.keys(it)) if (!columns.includes(k) && columns.length < 12) columns.push(k);
  }
  const rows = v.map((it) => columns.map((c) => cell((it as Record<string, unknown>)[c])));
  return { columns, rows };
}

const cell = (v: unknown): string => (v === undefined || v === null ? "" : asText(v));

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
  const table = asTable(v);
  if (table) return { kind: "table", ...table };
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
const NO_ACCESS = "You can't read this item, or it doesn't exist.";
const NEEDS_APPROVAL = "This step needs someone to approve it first.";
const TRY_LATER = "A part of Warden is not available right now. Try again in a minute.";
const ASK_ADMIN = "This step was stopped for safety. Ask an admin if you need it.";
const REPHRASE = "Warden could not turn this question into a safe plan. Ask it in other words.";
const TOOL_CHANGED = "This tool changed and must be approved again by an admin before it can run.";

export const CODE_TEXT: Record<string, string> = {
    CONFIRM_DECLINED: "You cancelled, so nothing was sent.",
    CONFIRM_TIMEOUT: "The confirmation time ran out, so nothing was sent.",
    INSUFFICIENT_FUNDS: "The company account does not have enough money for this.",
    BALANCE_UNAVAILABLE: "The company balance could not be checked, so nothing was sent.",
    AMOUNT_INVALID: "The amount is not valid.",
    CURRENCY_NOT_SUPPORTED: "Only EUR transfers are possible.",
    OUTCOME_UNKNOWN: "Do not repeat the transfer. Check the transactions first.",
    QUEUE_FULL: "Too many runs are waiting right now. Try again in a minute.",
    QUEUE_USER_LIMIT: "You already have several questions waiting. Let one finish or cancel one.",
    RUN_CANCELLED: "This run was cancelled before it started.",
    RUN_EXPIRED: "This question waited too long, so it was not run. Ask it again.",
    RUN_LIMIT: "You started too many runs recently. Try again later.",
    RESTRICTED_REFUSED: "This could not be started again with restricted data. Ask the question again.",
    USER_DISABLED: "Your account is switched off, so this run did not start.",
    QUESTION_UNREADABLE: "The saved question could not be read. Ask it again.",
    RESOURCE_GROUP_REQUIRED: NO_ACCESS,
    READER_DENIED: NO_ACCESS,
    VALUE_NOT_FOUND: NO_ACCESS,
    VALUE_EXPIRED: "This result is too old and was removed. Ask the question again.",
    VALUE_UNAVAILABLE: TRY_LATER,
    GROUP_REQUIRED: NO_ACCESS,
    RECIPIENT_NOT_IN_REQUEST: "The address was not in your question, so someone must approve it first.",
    RECIPIENT_UNPARSEABLE: "Warden could not read the address. Check it and ask again.",
    EXTERNAL_RECIPIENT: "This goes to someone outside the company, so someone must approve it first.",
    AMOUNT_OVER_THRESHOLD: "This amount is above the limit, so someone must approve it first.",
    CRITICAL_TOOL: NEEDS_APPROVAL,
    APPROVAL_PENDING: NEEDS_APPROVAL,
    APPROVAL_REJECTED: "An approver said no, so this step did not run.",
    APPROVAL_TIMEOUT: "Nobody decided in time, so this step did not run. Ask again.",
    APPROVAL_MISMATCH: "The step changed after it was shown to the approver, so it did not run. Ask again.",
    APPROVAL_UNAVAILABLE: TRY_LATER,
    PLAN_INVALID: REPHRASE,
    NO_SKILL_MATCH: "Warden has no tool for this question. Ask it in other words.",
    PLANNER_FAILED: "The planning model did not answer. Try again in a minute.",
    MODEL_BUSY: "The model is busy right now. Try again in a minute.",
    EXTRACTION_FAILED: "Warden could not read the answer from the data. Try again or ask it in other words.",
    NUMBER_NOT_IN_SOURCE: "The answer had a number or date that is not in the data, so it was not shown. Try again or ask it in other words.",
    LLM_CONFIDENTIALITY_EXCEEDED: "This data is too sensitive for the model, so the step was stopped.",
    TOOL_ERROR: "The tool could not find this item, or it failed.",
    TOOL_OUTCOME_UNKNOWN:
        "The tool did not answer, so Warden does not know if it worked. Check before you ask again.",
    EXECUTION_FAILED: "The tool failed. Try again later.",
    EXECUTION_INTERRUPTED: "The step was interrupted. Check the result before you ask again.",
    EXTERNAL_RESULT_TIMEOUT: "The tool took too long. Check the result before you ask again.",
    OUTPUT_SHAPE_MISMATCH: "The tool gave an answer in an unexpected form, so it was not used.",
    SANDBOX_TIMEOUT: "The program ran too long and was stopped.",
    SANDBOX_UNAVAILABLE: TRY_LATER,
    STEP_FAILED: "A step failed, so the run stopped. Try again, or ask it in other words.",
    STEP_ALREADY_USED: "This step already ran, so it was not run again.",
    STEP_LIMIT: "The plan has too many steps. Ask a smaller question.",
    RUN_TIMEOUT: "The run took too long and was stopped. Ask again, or ask a smaller question.",
    RUN_INTERRUPTED: "Warden restarted while this ran, so it stopped. Ask again.",
  RUN_NOT_RESUMABLE: "This run could not continue after a restart. Ask again.",
  RUN_HALTED: "An admin stopped this run.",
    RUN_NOT_FOUND: "This run could not be found.",
    RUN_BUNDLE_UNAVAILABLE: TRY_LATER,
    CAPABILITY_REVOKED: "An admin took this permission away while the run was working.",
    CAPABILITY_INVALID: "The permission for this run is not valid. Ask again.",
    CAPABILITY_CONSTRAINT: ASK_ADMIN,
    TOOL_NOT_IN_CAPABILITY: "You are not allowed to use this tool.",
    TOOL_QUARANTINED: "This tool is switched off until an admin checks it.",
    TOOL_DEFINITION_CHANGED: TOOL_CHANGED,
    TOOL_CHANGED: TOOL_CHANGED,
    TOOL_UNKNOWN: "This tool does not exist.",
    UNKNOWN_TOOL: "This tool does not exist.",
    TOOL_RISK_UNKNOWN: ASK_ADMIN,
    UNANNOTATED_HIGH_RISK_TOOL: ASK_ADMIN,
    URL_CONTAINS_NONPUBLIC_DATA: "The web address would send private data out, so it was stopped.",
    SINK_INTEGRITY: "This step would use untrusted data for an action, so it was stopped.",
    UNTRUSTED_IN_SINK: "This step would use untrusted data for an action, so it was stopped.",
    TAG_DENIED: ASK_ADMIN,
    LITERAL_SENSITIVE: "The text contains private data that may not go to this tool.",
    CONFIDENTIALITY_EXCEEDS_READERS: "This data may not go to this reader.",
    INPUT_INCOMPLETE: "A value this step needs is missing, so it was stopped.",
    ARGS_INVALID: "The step had values the tool does not accept, so it was stopped.",
    ARGS_INVALID_AT_CALL: "The step had values the tool does not accept, so it was stopped.",
    CALL_NOT_EXECUTABLE: "This step cannot be run.",
    FIELD_MISSING: "The data has no such field, so the step was stopped.",
    FOR_EACH_NOT_ARRAY: "The plan expected a list but got something else.",
    FOR_EACH_OVER_MAX: "The list is too long for one run. Ask a smaller question.",
    IF_ENUM_NO_CASE: "The plan has no path for this result, so it was stopped.",
    VALUE_NOT_JSON: "A result was not in the form the plan expected.",
    SERVICE_STARTING: "The service is starting. Try again in a moment.",
    NOTHING_FOUND: "Nothing was found, so the next step was not run.",
    PYTHON_FAILED: "The program failed. Its output is shown with the step.",
    VALUE_TOO_DEEP: "A result was too complex to read.",
    RAG_UNAVAILABLE: "The document search is not available right now. Try again in a minute.",
    PDP_UNAVAILABLE: TRY_LATER,
    AUDIT_UNAVAILABLE: TRY_LATER,
    REGISTRY_UNAVAILABLE: TRY_LATER,
    LABEL_RESOLUTION_FAILED: TRY_LATER,
    INTERNAL_ERROR: "Something went wrong inside Warden. Try again.",
    UNAUTHENTICATED: "Your session ended. Sign in again.",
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

// A queued run shows no place in line: the number would be a promise the stages cannot keep.
export function queueText(): string {
  return "Waiting to start.";
}

// A label's readers as text. Two or more entries starting with "&" are clauses that must all match,
// each a "|" list of alternatives (firewall values.Clauses). Anything malformed reads as nobody.
export function readersText(readers: readonly string[] | undefined): string {
  const r = readers ?? [];
  const bad = (id: string) => id === "" || id.startsWith("&") || id.includes("|");
  if (!r.some((x) => x.startsWith("&"))) return r.some(bad) ? "none" : r.join(", ") || "none";
  const clauses = r.map((x) => (x.startsWith("&") ? x.slice(1).split("|") : [""]));
  if (clauses.some((c) => c.includes("public") || c.some(bad))) return "none";
  return clauses.map((c) => c.join(" or ")).join(", and ");
}
