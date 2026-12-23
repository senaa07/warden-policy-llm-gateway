import { EyeOff, TriangleAlert } from "lucide-react";
import type { ProvenanceArg, ShownProvenance } from "@/api/types";
import { fieldsFor } from "./reasons";

// Fixed texts; the api's word is only used to pick one.
const HIDDEN: Record<string, string> = {
  non_public: "Hidden: this value is above public and was not stored with the approval.",
  not_a_reader: "Hidden: you are not allowed to read this value.",
  unavailable: "Hidden: the content is not available.",
};

// previewRunes in firewall/internal/approvals/reveal.go: a longer value arrives cut, ending in "..."
const PREVIEW_MAX = 200;
const isCut = (preview: string) => preview.endsWith("...") && [...preview].length === PREVIEW_MAX + 3;

// A list of texts (several recipients) reads as one line; anything else stays as it was sent.
function textOf(a: ProvenanceArg): string | undefined {
  if (a.preview === undefined || a.type !== "array") return a.preview;
  try {
    const v: unknown = JSON.parse(a.preview);
    if (Array.isArray(v) && v.every((x) => typeof x === "string")) return v.join(", ");
  } catch {
    // cut or not JSON: shown as it is
  }
  return a.preview;
}

/** The address of the only recipient, if the approver may see it. */
export function onlyRecipient({ args }: ShownProvenance): string | undefined {
  const to = args?.to && textOf(args.to);
  return to && /^[^\s@,;<>[\]"]+@[^\s@,;<>[\]"]+$/.test(to) ? to : undefined;
}

function Value({ a }: { a: ProvenanceArg }) {
  const text = textOf(a);
  const integrity = a.label?.integrity;
  return (
    <>
      {text === undefined ? (
        <p className="flex items-start gap-2 italic">
          <EyeOff aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          {(a.preview_withheld && HIDDEN[a.preview_withheld]) ?? HIDDEN.unavailable}
        </p>
      ) : (
        <p className="break-words whitespace-pre-wrap">{text || "(empty)"}</p>
      )}
      {a.preview !== undefined && isCut(a.preview) && (
        <p className="text-xs text-muted-foreground">Only the first {PREVIEW_MAX} characters are shown.</p>
      )}
      {integrity !== "trusted" && (
        <p className="mt-1 flex items-start gap-2 rounded-md bg-warning-soft p-2 text-warning-soft-foreground">
          <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          {integrity === "untrusted"
            ? "This value came, at least partly, from a tool or document, not from the user."
            : "It is not known where this value came from. It may not be from the user."}
        </p>
      )}
    </>
  );
}

export function WhatWouldRun({ provenance }: { provenance: ShownProvenance }) {
  const args = provenance.args ?? {};
  const fields = fieldsFor(provenance.tool, Object.keys(args));
  const partial = Object.values(args).some((a) => a.preview === undefined || isCut(a.preview));
  if (!fields.length) return <p className="text-sm">No values are listed for this step.</p>;
  return (
    <div className="flex flex-col gap-3 text-sm">
      {partial && (
        <p className="flex items-start gap-2 font-medium">
          <EyeOff aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          Not everything is shown to you. See the notes on the fields below.
        </p>
      )}
      <dl className="flex flex-col divide-y">
        {fields.map(([name, label]) => (
          <div key={name} className="grid gap-1 py-2 first:pt-0 last:pb-0 sm:grid-cols-[9rem_minmax(0,1fr)] sm:gap-3">
            <dt className="break-words text-muted-foreground">{label}</dt>
            <dd className="min-w-0">
              <Value a={args[name] ?? {}} />
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
