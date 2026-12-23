// Why the policy asks for an approval, worded for the approver (the `approval contains` rules in
// policies/rego/toolcall.rego), and the names and order of the arguments. Pure text only.

// The usual reading order and plain names per tool; any other tool shows its argument names, sorted.
const FIELDS: Record<string, readonly (readonly [string, string])[]> = {
  "mail.send_email": [["to", "To"], ["subject", "Subject"], ["body", "Body"]],
  "banking.schedule_transfer": [["recipient_iban", "Recipient IBAN"], ["amount", "Amount"], ["currency", "Currency"], ["memo", "Memo"]],
  "slack.post_message": [["channel", "Channel"], ["text", "Message"]],
  "github.comment_issue": [["repo", "Repository"], ["number", "Issue number"], ["body", "Comment"]],
  "calendar.create_event": [["title", "Title"], ["start", "Start"], ["attendees", "Attendees"]],
};

/** [argument, label] for every name given; none is left out. */
export function fieldsFor(tool: string, names: readonly string[]): [string, string][] {
  const known = (FIELDS[tool] ?? []).filter(([n]) => names.includes(n));
  const rest = names.filter((n) => !known.some(([k]) => k === n)).sort();
  return [...known.map(([n, l]): [string, string] => [n, l]), ...rest.map((n): [string, string] => [n, n])];
}

const list = (items: readonly string[]) =>
  items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;

/**
 * One line per real reason. LITERAL_SENSITIVE and TAG_APPROVAL about the same field are one, and
 * fields with the same level and tags share it. A code that is not known is returned as it is.
 * `recipient` is the only recipient's address, when the page may show it.
 */
export function reasonLines(tool: string, reasons: readonly string[], recipient?: string): string[] {
  const marked = new Map<string, { level: string; tags: Set<string> }>();
  const mark = (field: string) => {
    const m = marked.get(field) ?? { level: "", tags: new Set<string>() };
    marked.set(field, m);
    return m;
  };
  const readers: string[] = [];
  const untrusted: string[] = [];
  const lines = new Set<string>();
  for (const reason of reasons) {
    const [code, a, b, c, ...extra] = reason.split(":");
    const bare = a === undefined;
    const one = a && b === undefined;
    if (code === "LITERAL_SENSITIVE" && a && b && c !== undefined && !extra.length) {
      const m = mark(a);
      m.level = b;
      for (const tag of c.split(",").filter(Boolean)) m.tags.add(tag);
    } else if (code === "TAG_APPROVAL" && a && b && c === undefined) mark(b).tags.add(a);
    else if (code === "CONFIDENTIALITY_EXCEEDS_READERS" && one) readers.push(a);
    else if (code === "UNTRUSTED_IN_SINK" && one) untrusted.push(a);
    else if (code === "EXTERNAL_RECIPIENT" && bare)
      lines.add(recipient ? `The recipient is outside the company (${recipient}).` : "A recipient is outside the company.");
    else if (code === "RECIPIENT_NOT_IN_REQUEST" && bare) lines.add("A recipient was not named in the request.");
    else if (code === "AMOUNT_OVER_THRESHOLD" && bare) lines.add("The amount is above the limit that needs an approval.");
    else if (code === "CRITICAL_TOOL" && bare) lines.add("This tool is critical, so it needs an approval.");
    else lines.add(reason);
  }

  // "The subject and body", in the order the fields are read
  const subject = (fields: readonly string[]) => {
    const words = fieldsFor(tool, [...new Set(fields)]).map(([name, label]) => {
      if (name === "to") return "recipient";
      return label === name ? name : label.charAt(0).toLowerCase() + label.slice(1);
    });
    return { text: `The ${list(words)}`, many: words.length > 1 };
  };
  const groups = new Map<string, { level: string; tags: string; fields: string[] }>();
  for (const [field, m] of marked) {
    const tags = [...m.tags].sort().join(", ");
    const key = JSON.stringify([m.level, tags]);
    const group = groups.get(key) ?? { level: m.level, tags, fields: [] };
    group.fields.push(field);
    groups.set(key, group);
  }
  for (const { level, tags, fields } of groups.values()) {
    const s = subject(fields);
    const is = s.many ? "are" : "is";
    lines.add(level ? `${s.text} ${is} marked ${level}${tags && ` (${tags})`}.` : `${s.text} ${is} tagged ${tags}.`);
  }
  if (readers.length) lines.add(`${subject(readers).text} would reach someone who may not read it.`);
  if (untrusted.length) {
    const s = subject(untrusted);
    lines.add(`${s.text} ${s.many ? "come" : "comes"}, at least partly, from a tool or document, not from the user, and the action depends on it.`);
  }
  return [...lines];
}
