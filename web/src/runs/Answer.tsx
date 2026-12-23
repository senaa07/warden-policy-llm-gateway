import { useQuery } from "@tanstack/react-query";
import { EyeOff, FileText, RotateCw, TimerOff } from "lucide-react";
import { api } from "@/api/client";
import type { ValueReveal } from "@/api/types";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { DataTable } from "@/runs/DataTable";
import type { Ref } from "@/runs/events";
import { classifyRevealed, sourceLabel, readersText } from "@/runs/format";
import { splitOutput } from "@/runs/structured";

// "untrusted" only says where a text came from, so here it is said in plain words, not as an alarm.
// The Details timeline and the approvals keep the technical word.
const ORIGIN =
  "This text came from a tool or a document, so Warden never takes instructions, recipients or accounts from it.";

// One subdued line per part: confidentiality first, then origin, then readers.
function Labels({ r }: { r: Ref }) {
  const conf = r.confidentiality.charAt(0).toUpperCase() + r.confidentiality.slice(1);
  const high = r.confidentiality === "confidential" || r.confidentiality === "restricted";
  return (
    <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
      {high ? <Badge variant="secondary">{conf}</Badge> : <span>{conf}</span>}
      <span aria-hidden="true">·</span>
      {r.integrity === "untrusted" ? (
        <span title={ORIGIN}>from a tool or document</span>
      ) : (
        <span>{r.integrity}</span>
      )}
      {r.readers.length > 0 && (
        <>
          <span aria-hidden="true">·</span>
          <span>readers: {readersText(r.readers)}</span>
        </>
      )}
    </p>
  );
}

// Content only ever comes from the reveal route; a withheld or expired part is said plainly.
// Sources sort to the bottom of the card (order-last); everything is a React text node.
function Part({ runId, r, index }: { runId: string; r: Ref; index: number }) {
  const q = useQuery({
    queryKey: ["run", runId, "value", r.value_id, index],
    queryFn: ({ signal }) =>
      api<ValueReveal>(
        `/api/v1/runs/${encodeURIComponent(runId)}/values/${encodeURIComponent(r.value_id)}?part=${index}`,
        { signal },
      ),
    staleTime: Infinity,
  });
  let body;
  let last = false;
  if (q.isPending) body = <Skeleton lines={2} />;
  else if (q.isError)
    body = (
      <div className="flex flex-wrap items-center gap-3 text-sm">
        <p className="text-destructive">This part could not be loaded.</p>
        <Button variant="outline" size="sm" loading={q.isFetching} onClick={() => void q.refetch()}>
          <RotateCw aria-hidden="true" />
          Try again
        </Button>
      </div>
    );
  else if (q.data.state === "shown") {
    const c = classifyRevealed(q.data.content);
    const py = q.data.python;
    if (py) {
      const base = `/api/v1/runs/${encodeURIComponent(runId)}/values/${encodeURIComponent(r.value_id)}/files/`;
      const output = splitOutput(q.data.content);
      const rows = output.reduce((n, s) => (s.kind === "table" ? n + s.table.rows.length : n), 0);
      body = (
        <div className="flex min-w-0 flex-col gap-3">
          {py.failed && <p className="text-sm text-destructive">The program failed.</p>}
          {output.map((s, i) =>
            s.kind === "table" ? (
              <DataTable key={i} table={s.table} />
            ) : (
              <pre key={i} className="whitespace-pre-wrap break-words text-sm">
                {s.text}
              </pre>
            ),
          )}
          {py.images.map((im) => (
            <img
              key={im.file_id}
              src={base + encodeURIComponent(im.file_id)}
              alt={`Chart made by the program: ${im.name}${rows > 0 ? `. The program also printed a table with ${rows} rows, shown before the chart.` : ""}`}
              className="h-auto max-w-full self-start rounded-lg border"
            />
          ))}
        </div>
      );
    } else if (c.kind === "table") {
      body = (
        <Table>
          <TableHeader>
            <TableRow>
              {c.columns.map((h) => (
                <TableHead key={h}>{h}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {c.rows.map((row, i) => (
              <TableRow key={i}>
                {row.map((v, j) => (
                  <TableCell key={j} className="whitespace-pre-wrap break-words">
                    {v}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      );
    } else if (c.kind === "sources") {
      last = true;
      body = (
        <div className="flex flex-col gap-2">
          <h3 className="text-sm font-semibold">Sources</h3>
          {c.items.length === 0 ? (
            <p className="text-sm text-muted-foreground">No sources.</p>
          ) : (
            <ol className="flex flex-col gap-2 text-sm">
              {c.items.map((s, i) => (
                <li key={i} className="flex gap-2">
                  <FileText aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                  <span className="min-w-0">
                    <span className="block break-words">{s.title}</span>
                    <span className="block text-xs break-all text-muted-foreground">{sourceLabel(s.uri)}</span>
                  </span>
                </li>
              ))}
            </ol>
          )}
        </div>
      );
    } else if (c.kind === "fields") {
      body = (
        <dl className="grid gap-x-6 gap-y-1 sm:grid-cols-[auto_1fr]">
          {c.fields.map((f) => (
            <div key={f.key} className="contents">
              <dt className="text-sm text-muted-foreground">{f.key}</dt>
              <dd className="mb-2 font-medium break-words whitespace-pre-wrap sm:mb-0">{f.value}</dd>
            </div>
          ))}
        </dl>
      );
    } else
      body = <p className="max-w-prose text-lg leading-relaxed break-words whitespace-pre-wrap">{c.text}</p>;
  } else if (q.data.state === "withheld")
    body = (
      <p className="flex items-center gap-2 text-sm italic">
        <EyeOff aria-hidden="true" className="size-4 shrink-0" />
        Withheld: you are not a permitted reader of this part.
      </p>
    );
  else
    body = (
      <p className="flex items-center gap-2 text-sm italic">
        <TimerOff aria-hidden="true" className="size-4 shrink-0" />
        Expired: this content is no longer available.
      </p>
    );
  return (
    // the whole text is in the DOM at once; the delay only softens how the parts appear
    <div
      key={q.status}
      className={`flex min-w-0 flex-col gap-1.5 ${q.isSuccess ? "animate-enter" : ""} ${last ? "order-last border-t pt-4" : ""}`}
      style={{ animationDelay: `${Math.min(index, 3) * 80}ms`, animationFillMode: "backwards" }}
    >
      {body}
      <Labels r={r} />
    </div>
  );
}

export function Answer({ runId, parts }: { runId: string; parts: Ref[] }) {
  if (parts.length === 0) return null;
  return (
    <div className="flex flex-col gap-5">
      {parts.map((r, i) => (
        <Part key={i} runId={runId} r={r} index={i} />
      ))}
    </div>
  );
}
