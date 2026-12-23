import type { ProvenanceArg, ShownProvenance } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { readersText } from "@/runs/format";

// Fixed texts for a preview that is not shown; the api's word is only used to pick one.
const WITHHELD: Record<string, string> = {
  non_public: "content above public: not stored with the approval",
  not_a_reader: "withheld: you are not a reader of this value",
  unavailable: "content unavailable",
};

function Arg({ name, a }: { name: string; a: ProvenanceArg }) {
  const l = a.label;
  return (
    <li className="flex flex-col gap-1 rounded-md border p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono font-medium">{name}</span>
        {a.type && <Badge variant="outline">type {a.type}</Badge>}
        {a.literal && <Badge variant="outline">literal</Badge>}
      </div>
      <div className="text-xs text-muted-foreground">
        producer: <span className="font-mono">{a.producer ?? "unknown"}</span>
      </div>
      <div className="flex flex-wrap items-center gap-1">
        <Badge variant="outline">integrity {l?.integrity ?? "unknown"}</Badge>
        <Badge variant="outline">confidentiality {l?.confidentiality ?? "unknown"}</Badge>
        <Badge variant="outline">readers {readersText(l?.readers)}</Badge>
      </div>
      {a.preview !== undefined ? (
        <p className="whitespace-pre-wrap rounded bg-muted p-2">{a.preview}</p>
      ) : (
        <p className="italic">
          {(a.preview_withheld && WITHHELD[a.preview_withheld]) ?? "content unavailable"}
        </p>
      )}
    </li>
  );
}

export function ProvenanceTree({ provenance }: { provenance: ShownProvenance }) {
  const names = Object.keys(provenance.args ?? {}).sort();
  return (
    <ul className="flex flex-col gap-2">
      <li className="flex flex-col gap-2">
        <span className="font-mono font-medium">{provenance.tool}</span>
        <ul className="ml-4 flex flex-col gap-2 border-l pl-3">
          {names.map((n) => (
            <Arg key={n} name={n} a={provenance.args[n] ?? {}} />
          ))}
        </ul>
      </li>
    </ul>
  );
}
