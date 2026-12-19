import { useQuery } from "@tanstack/react-query";
import { api } from "@/api/client";
import type { ValueReveal } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import type { Ref } from "@/runs/events";
import { classifyRevealed, sourceLabel } from "@/runs/format";

// One subdued line per part: confidentiality first, then integrity, then readers.
function Labels({ r }: { r: Ref }) {
  const conf = r.confidentiality.charAt(0).toUpperCase() + r.confidentiality.slice(1);
  const high = r.confidentiality === "confidential" || r.confidentiality === "restricted";
  return (
    <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
      {high ? <Badge variant="secondary">{conf}</Badge> : <span>{conf}</span>}
      <span>·</span>
      {r.integrity === "untrusted" ? (
        <Badge variant="destructive">untrusted</Badge>
      ) : (
        <span>{r.integrity}</span>
      )}
      <span>·</span>
      <span>readers: {r.readers.join(", ") || "none"}</span>
    </p>
  );
}

// Content only ever comes from the reveal route; a withheld or expired part is said plainly.
// Sources sort to the bottom of the card (order-last); everything is a React text node.
function Part({ runId, r }: { runId: string; r: Ref }) {
  const q = useQuery({
    queryKey: ["run", runId, "value", r.value_id],
    queryFn: ({ signal }) =>
      api<ValueReveal>(
        `/api/v1/runs/${encodeURIComponent(runId)}/values/${encodeURIComponent(r.value_id)}`,
        { signal },
      ),
    staleTime: Infinity,
  });
  let body;
  let last = false;
  if (q.isPending) body = <p className="text-sm text-muted-foreground">Loading...</p>;
  else if (q.isError) body = <p className="text-sm text-destructive">This part could not be loaded.</p>;
  else if (q.data.state === "shown") {
    const c = classifyRevealed(q.data.content);
    if (c.kind === "sources") {
      last = true;
      body = (
        <div className="flex flex-col gap-1">
          <h3 className="text-sm font-medium">Sources</h3>
          {c.items.length === 0 ? (
            <p className="text-sm text-muted-foreground">No sources.</p>
          ) : (
            <ol className="list-decimal pl-5 text-sm">
              {c.items.map((s, i) => (
                <li key={i}>
                  {s.title}
                  <span className="break-all text-muted-foreground"> {sourceLabel(s.uri)}</span>
                </li>
              ))}
            </ol>
          )}
        </div>
      );
    } else if (c.kind === "fields") {
      body = (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          {c.fields.map((f) => (
            <div key={f.key} className="contents">
              <dt className="text-sm text-muted-foreground">{f.key}</dt>
              <dd className="whitespace-pre-wrap break-words">{f.value}</dd>
            </div>
          ))}
        </dl>
      );
    } else body = <p className="whitespace-pre-wrap text-lg leading-relaxed">{c.text}</p>;
  } else if (q.data.state === "withheld")
    body = <p className="text-sm italic">Withheld: you are not a permitted reader of this part.</p>;
  else body = <p className="text-sm italic">Expired: this content is no longer available.</p>;
  return (
    <div className={`flex flex-col gap-1 ${last ? "order-last border-t pt-3" : ""}`}>
      {body}
      <Labels r={r} />
    </div>
  );
}

export function Answer({ runId, parts }: { runId: string; parts: Ref[] }) {
  if (parts.length === 0) return null;
  return (
    <div className="flex flex-col gap-4">
      {parts.map((r) => (
        <Part key={r.value_id} runId={runId} r={r} />
      ))}
    </div>
  );
}
