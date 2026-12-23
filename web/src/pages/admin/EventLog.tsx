import { useState, type ReactNode } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { ChevronRight, ScrollText } from "lucide-react";
import { api } from "@/api/client";
import { ErrorState } from "@/app/ErrorState";
import { JsonText } from "@/components/JsonText";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PageHeader } from "@/components/ui/page-header";
import { TableSkeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { Time } from "@/components/ui/time";
import { cn } from "@/lib/utils";

const PAGE = 50;

export interface EventView {
  at: string;
  kind: string;
  label: string | undefined; // human words; an unknown kind is spelled out from its name
  tone: string | null; // a word of the shared status map
  meta: ReactNode; // actor, run, address
  details: unknown;
}

const words = (kind: string) => kind.charAt(0).toUpperCase() + kind.slice(1).replaceAll("_", " ");
const asText = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));

function Details({ value }: { value: unknown }) {
  const entries = value && typeof value === "object" && !Array.isArray(value) ? Object.entries(value) : [];
  return (
    <>
      {entries.length === 0 && <p className="text-muted-foreground">No details.</p>}
      {entries.length > 0 && (
        <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[minmax(0,12rem)_1fr]">
          {entries.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="font-mono text-xs break-all text-muted-foreground">{k}</dt>
              <dd className="min-w-0 break-words">{asText(v)}</dd>
            </div>
          ))}
        </dl>
      )}
      <details>
        <summary className="cursor-pointer py-1 text-xs text-muted-foreground">JSON</summary>
        <JsonText value={value} />
      </details>
    </>
  );
}

function Row({ view, id }: { view: EventView; id: number }) {
  const [open, setOpen] = useState(false);
  const panel = `event-${id}`;
  return (
    <li className="animate-item border-t first:border-t-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm">
        <Time iso={view.at} className="w-28 shrink-0 text-xs text-muted-foreground" />
        {view.tone && <StatusBadge status={view.tone} />}
        <span className="font-medium">{view.label ?? words(view.kind)}</span>
        <code className="font-mono text-xs break-all text-muted-foreground">{view.kind}</code>
        <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">{view.meta}</span>
        <Button
          variant="ghost"
          size="sm"
          className="ml-auto"
          aria-expanded={open}
          aria-controls={panel}
          onClick={() => setOpen(!open)}
        >
          <ChevronRight aria-hidden="true" className={cn("transition-transform duration-150", open && "rotate-90")} />
          Details
        </Button>
      </div>
      {open && (
        <div id={panel} className="flex animate-enter flex-col gap-2 px-3 pb-3 text-sm">
          <Details value={view.details} />
        </div>
      )}
    </li>
  );
}

// Shared by the security-event and auth-event pages: newest first, `before=<last id>` paging.
// The filters only narrow the rows already loaded.
export function EventLog<E extends { id: number }>(props: {
  title: string;
  path: string;
  view: (e: E) => EventView;
}) {
  const [text, setText] = useState("");
  const [kind, setKind] = useState("");
  const q = useInfiniteQuery({
    queryKey: ["admin", props.path],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam, signal }) => {
      const p = new URLSearchParams({ limit: String(PAGE) });
      if (pageParam !== null) p.set("before", String(pageParam));
      return api<{ events: E[] }>(`/api/v1/admin/${props.path}?${p.toString()}`, { signal });
    },
    getNextPageParam: (last) =>
      last.events.length < PAGE ? undefined : last.events[last.events.length - 1]?.id,
  });
  const events = q.data?.pages.flatMap((p) => p.events) ?? [];
  const rows = events.map((e) => ({ e, view: props.view(e) }));
  const kinds = [...new Set(rows.map((r) => r.view.kind))].sort();
  const needle = text.trim().toLowerCase();
  const shown = rows.filter(
    ({ e, view }) =>
      (kind === "" || view.kind === kind) &&
      (needle === "" || `${view.label ?? words(view.kind)} ${JSON.stringify(e)}`.toLowerCase().includes(needle)),
  );
  const filtered = kind !== "" || needle !== "";
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={props.title} description="Newest first. Filters apply to the events loaded so far." />
      {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
      {q.isPending && <TableSkeleton rows={6} cols={4} />}
      {!q.isError && q.isSuccess && events.length === 0 && (
        <EmptyState icon={ScrollText} title="No events.">
          Events appear here as Warden records them.
        </EmptyState>
      )}
      {!q.isError && events.length > 0 && (
        <>
          <div className="flex flex-wrap items-end gap-3">
            <div className="flex min-w-0 flex-1 basis-56 flex-col gap-1.5 sm:max-w-sm">
              <Label htmlFor="event-text">Filter by text</Label>
              <Input id="event-text" type="search" value={text} onChange={(e) => setText(e.target.value)} />
            </div>
            <div className="flex min-w-0 flex-col gap-1.5">
              <Label htmlFor="event-kind">Kind</Label>
              <select
                id="event-kind"
                className="h-10 max-w-full rounded-md border border-input bg-card px-3 text-sm text-foreground"
                value={kind}
                onChange={(e) => setKind(e.target.value)}
              >
                <option value="">All kinds</option>
                {kinds.map((k) => (
                  <option key={k} value={k}>
                    {k}
                  </option>
                ))}
              </select>
            </div>
            <p role="status" className="py-2 text-sm text-muted-foreground tabular-nums">
              {shown.length} of {events.length} loaded
            </p>
          </div>
          {shown.length === 0 && filtered ? (
            <p className="text-sm text-muted-foreground">No loaded event matches the filter.</p>
          ) : (
            <ul className="overflow-hidden rounded-lg border bg-card">
              {shown.map(({ e, view }) => (
                <Row key={e.id} id={e.id} view={view} />
              ))}
            </ul>
          )}
        </>
      )}
      {!q.isError && q.hasNextPage && (
        <Button variant="outline" className="self-start" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
          Load more
        </Button>
      )}
    </div>
  );
}
