import { useInfiniteQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import type { RunList } from "@/api/types";
import { useSession } from "@/auth/session";
import { ErrorState } from "@/app/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const PAGE = 50;

interface Cursor {
  before: string;
  before_id: string;
}

export function MyRuns() {
  const { hasRole } = useSession();
  const q = useInfiniteQuery({
    queryKey: ["runs"],
    initialPageParam: null as Cursor | null,
    queryFn: ({ pageParam, signal }) => {
      const p = new URLSearchParams({ limit: String(PAGE) });
      if (pageParam) {
        p.set("before", pageParam.before);
        p.set("before_id", pageParam.before_id);
      }
      return api<RunList>(`/api/v1/runs?${p.toString()}`, { signal });
    },
    getNextPageParam: (last) => {
      const tail = last.runs[last.runs.length - 1];
      if (last.runs.length < PAGE || !tail?.started_at) return undefined;
      return { before: tail.started_at, before_id: tail.run_id };
    },
  });

  if (q.isError) return <ErrorState error={q.error} />;
  const runs = q.data?.pages.flatMap((p) => p.runs) ?? [];
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">{hasRole("admin") ? "All runs" : "My runs"}</h1>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Run</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Started</TableHead>
            <TableHead>Ended</TableHead>
            {hasRole("admin") && <TableHead />}
          </TableRow>
        </TableHeader>
        <TableBody>
          {runs.map((r) => (
            <TableRow key={r.run_id}>
              <TableCell>
                <Link className="font-mono underline" to={`/runs/${encodeURIComponent(r.run_id)}`}>
                  {r.run_id}
                </Link>
              </TableCell>
              <TableCell>
                <span className="flex flex-wrap items-center gap-1">
                  {r.status === "queued" ? (
                    <Badge variant="outline">queued</Badge>
                  ) : r.cancelled ? (
                    "cancelled"
                  ) : (
                    r.status
                  )}
                  {r.cached && <Badge variant="secondary">saved answer</Badge>}
                </span>
              </TableCell>
              <TableCell>{r.started_at ?? ""}</TableCell>
              <TableCell>{r.ended_at ?? ""}</TableCell>
              {hasRole("admin") && (
                <TableCell>
                  <Link className="underline" to={`/admin/runs/${encodeURIComponent(r.run_id)}/trace`}>
                    Trace
                  </Link>
                </TableCell>
              )}
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {q.isPending && <p className="text-sm text-muted-foreground">Loading...</p>}
      {q.isSuccess && runs.length === 0 && <p className="text-sm text-muted-foreground">No runs yet.</p>}
      {q.hasNextPage && (
        <Button
          variant="outline"
          className="self-start"
          disabled={q.isFetchingNextPage}
          onClick={() => void q.fetchNextPage()}
        >
          Load more
        </Button>
      )}
    </div>
  );
}
