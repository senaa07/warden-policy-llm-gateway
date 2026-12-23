import { Badge } from "@/components/ui/badge";
import { badgeFor } from "@/runs/events";
import { codeText, readersText } from "@/runs/format";
import type { Ref, RunEvent } from "@/runs/events";

export function RefBadges({ r }: { r: Ref }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <span className="text-xs">{r.label}</span>
      <Badge variant="outline">integrity {r.integrity}</Badge>
      <Badge variant="outline">confidentiality {r.confidentiality}</Badge>
      <Badge variant="outline">readers {readersText(r.readers)}</Badge>
    </span>
  );
}

// Every server string below is a React text child: never markup.
export function RunTimeline({ events: all }: { events: RunEvent[] }) {
  const events = all.filter((e) => e.kind !== "working"); // progress notes show as the status line
  if (events.length === 0) return <p className="text-sm text-muted-foreground">No events yet.</p>;
  return (
    <ol className="flex flex-col gap-2">
      {events.map((e) => {
        const b = badgeFor(e);
        return (
          <li key={e.seq} className="flex flex-col gap-1 rounded-md border p-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted-foreground">#{e.seq}</span>
              <span className="font-medium">{e.kind}</span>
              {e.tool !== null && <span className="font-mono text-xs">{e.tool}</span>}
              <Badge variant={b.variant}>{b.text}</Badge>
              <span className="text-xs text-muted-foreground">{e.at}</span>
            </div>
            {codeText(e.code) && <p>{codeText(e.code)}</p>}
            {e.message !== null && <p className="whitespace-pre-wrap">{e.message}</p>}
            {e.refs.length > 0 && (
              <div className="flex flex-col gap-1">
                {e.refs.map((r) => (
                  <RefBadges key={r.value_id} r={r} />
                ))}
              </div>
            )}
          </li>
        );
      })}
    </ol>
  );
}
