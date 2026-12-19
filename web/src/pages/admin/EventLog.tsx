import { useInfiniteQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { api } from "@/api/client";
import { ErrorState } from "@/app/ErrorState";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const PAGE = 50;

// Shared by the security-event and auth-event pages: newest first, `before=<last id>` paging.
export function EventLog<E extends { id: number }>(props: {
  title: string;
  path: string;
  heads: string[];
  row: (e: E) => ReactNode;
}) {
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
  if (q.isError) return <ErrorState error={q.error} />;
  const events = q.data?.pages.flatMap((p) => p.events) ?? [];
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">{props.title}</h1>
      <Table>
        <TableHeader>
          <TableRow>
            {props.heads.map((h) => (
              <TableHead key={h}>{h}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>{events.map((e) => props.row(e))}</TableBody>
      </Table>
      {q.isPending && <p className="text-sm text-muted-foreground">Loading...</p>}
      {q.isSuccess && events.length === 0 && <p className="text-sm text-muted-foreground">No events.</p>}
      {q.hasNextPage && (
        <Button variant="outline" className="self-start" disabled={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
          Load more
        </Button>
      )}
    </div>
  );
}
