import { Ban, Check, CircleCheck, Flag, ListChecks, Play, ShieldCheck, UserCheck, UserRoundSearch, X } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { StatusBadge } from "@/components/ui/status-badge";
import { Time } from "@/components/ui/time";
import { badgeFor } from "@/runs/events";
import { codeText, readersText } from "@/runs/format";
import type { EventKind, Ref, RunEvent } from "@/runs/events";

export function RefBadges({ r }: { r: Ref }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <span className="text-xs break-all">{r.label}</span>
      <Badge variant="outline">integrity {r.integrity}</Badge>
      <Badge variant="outline">confidentiality {r.confidentiality}</Badge>
      <Badge variant="outline" className="break-all whitespace-normal">
        readers {readersText(r.readers)}
      </Badge>
    </span>
  );
}

// Plain words for each event, shown beside the technical kind.
const KINDS: Record<Exclude<EventKind, "working">, [string, LucideIcon]> = {
  plan: ["Plan made", ListChecks],
  step_decided: ["Policy check", ShieldCheck],
  step_result: ["Tool result", Play],
  approval_requested: ["Approval asked", UserRoundSearch],
  approval_decided: ["Approval decision", UserCheck],
  answer: ["Answer ready", Check],
  run_ended: ["Run ended", Flag],
};

function iconOf(e: RunEvent, fallback: LucideIcon): [LucideIcon, string] {
  const variant = badgeFor(e).variant;
  if (variant === "destructive") return [e.kind === "step_decided" ? Ban : X, "text-destructive"];
  if (e.kind === "run_ended") return [CircleCheck, "text-success"];
  return [fallback, "text-muted-foreground"];
}

// Every server string below is a React text child: never markup.
export function RunTimeline({ events: all }: { events: RunEvent[] }) {
  const events = all.filter((e) => e.kind !== "working"); // progress notes show as the status line
  if (events.length === 0) return <p className="text-sm text-muted-foreground">No events yet.</p>;
  return (
    <ol className="flex flex-col">
      {events.map((e, i) => {
        const b = badgeFor(e);
        const [words, kindIcon] = KINDS[e.kind as Exclude<EventKind, "working">];
        const [Icon, tone] = iconOf(e, kindIcon);
        const code = codeText(e.code);
        return (
          <li key={e.seq} className="animate-item relative flex gap-3 pb-4 text-sm last:pb-0">
            {i < events.length - 1 && (
              <span aria-hidden="true" className="absolute top-7 bottom-1 left-3 w-px bg-border" />
            )}
            <span aria-hidden="true" className="flex size-6 shrink-0 items-center justify-center rounded-full border bg-card">
              <Icon className={`size-3.5 ${tone}`} />
            </span>
            <div className="flex min-w-0 flex-1 flex-col gap-1">
              <div className="flex min-h-6 flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-medium">{words}</span>
                <span className="font-mono text-xs text-muted-foreground">{e.kind}</span>
                {e.tool !== null && <span className="font-mono text-xs break-all">{e.tool}</span>}
                {/* a badge that only repeats the kind says nothing */}
                {b.text !== e.kind && (
                  <StatusBadge status={b.text} className="h-auto break-all whitespace-normal" />
                )}
                <span className="ml-auto text-xs text-muted-foreground">
                  <Time iso={e.at} /> · #{e.seq}
                </span>
              </div>
              {code && <p>{code}</p>}
              {e.message !== null && <p className="break-words whitespace-pre-wrap">{e.message}</p>}
              {e.refs.length > 0 && (
                <div className="flex flex-col gap-1">
                  {e.refs.map((r) => (
                    <RefBadges key={r.value_id} r={r} />
                  ))}
                </div>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
