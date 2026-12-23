import { EyeOff, ShieldAlert, ShieldCheck } from "lucide-react";
import type { ProvenanceArg, ShownProvenance } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { readersText } from "@/runs/format";

// Fixed texts for a preview that is not shown; the api's word is only used to pick one.
const WITHHELD: Record<string, string> = {
  non_public: "content above public: not stored with the approval",
  not_a_reader: "withheld: you are not a reader of this value",
  unavailable: "content unavailable",
};

function Arg({ name, a }: { name: string; a: ProvenanceArg }) {
  const l = a.label;
  // anything that is not plainly trusted gets the warning mark
  const trusted = l?.integrity === "trusted";
  const Mark = trusted ? ShieldCheck : ShieldAlert;
  return (
    // the two pseudo elements draw the branch: a tick to this node, and the trunk down to the next
    <li className="relative pl-4 before:absolute before:top-5 before:left-0 before:w-4 before:border-t after:absolute after:-top-2 after:bottom-0 after:left-0 after:border-l last:after:bottom-auto last:after:h-7">
      <div className={cn("flex min-w-0 flex-col gap-1.5 rounded-lg border p-3 text-sm", !trusted && "border-warning")}>
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono font-semibold break-all">{name}</span>
          <Badge variant={trusted ? "success" : "warning"}>
            <Mark aria-hidden="true" />
            integrity {l?.integrity ?? "unknown"}
          </Badge>
          {a.type && <Badge variant="outline">type {a.type}</Badge>}
          {a.literal && <Badge variant="outline">literal</Badge>}
        </div>
        {a.preview !== undefined ? (
          <p className="rounded-md bg-muted p-2 font-mono break-words whitespace-pre-wrap">{a.preview}</p>
        ) : (
          <p className="flex items-start gap-2 rounded-md border border-dashed p-2 italic">
            <EyeOff aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
            {(a.preview_withheld && WITHHELD[a.preview_withheld]) ?? "content unavailable"}
          </p>
        )}
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          <span>
            producer: <span className="font-mono break-all text-foreground">{a.producer ?? "unknown"}</span>
          </span>
          <span>confidentiality {l?.confidentiality ?? "unknown"}</span>
          <span className="break-words">readers {readersText(l?.readers)}</span>
        </div>
      </div>
    </li>
  );
}

export function ProvenanceTree({ provenance }: { provenance: ShownProvenance }) {
  const names = Object.keys(provenance.args ?? {}).sort();
  return (
    <div className="flex min-w-0 flex-col">
      <span className="w-fit max-w-full rounded-md bg-muted px-2 py-1 font-mono text-sm font-semibold break-all">
        {provenance.tool}
      </span>
      <ul className="ml-3 flex flex-col gap-2 pt-2">
        {names.map((n) => (
          <Arg key={n} name={n} a={provenance.args[n] ?? {}} />
        ))}
      </ul>
    </div>
  );
}
