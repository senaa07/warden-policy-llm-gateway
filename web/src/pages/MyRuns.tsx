import { useInfiniteQuery } from "@tanstack/react-query";
import { History } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import type { RunList, RunSummary } from "@/api/types";
import { useSession } from "@/auth/session";
import { ErrorState } from "@/app/ErrorState";
import { durationText } from "@/approvals/time";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { TableSkeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { Time } from "@/components/ui/time";
import { cn } from "@/lib/utils";

const PAGE = 50;

interface Cursor {
  before: string;
  before_id: string;
}

// one set of columns for the header and the rows; rows stack below md
const COLS = "md:grid md:grid-cols-[minmax(0,1fr)_17rem_8rem_6rem] md:items-center md:gap-4";
const ADMIN_COLS = "md:grid md:grid-cols-[minmax(0,1fr)_17rem_8rem_6rem_3rem] md:items-center md:gap-4";

function Row({ r, admin }: { r: RunSummary; admin: boolean }) {
  const status = r.status === "queued" ? "queued" : r.cancelled ? "cancelled" : r.status;
  const took = durationText(r.started_at, r.ended_at);
  const id = encodeURIComponent(r.run_id);
  return (
    <li className={cn("flex animate-item flex-col gap-1.5 border-t px-4 py-2.5 first:border-t-0 hover:bg-muted/60", admin ? ADMIN_COLS : COLS)}>
      <div className="min-w-0">
        <Link
          className="inline-flex min-h-10 items-center font-mono text-sm break-all text-primary underline-offset-4 hover:underline md:min-h-0"
          to={`/runs/${id}`}
        >
          {r.run_id}
        </Link>
        {admin && <p className="truncate text-xs text-muted-foreground">{r.user_id}</p>}
      </div>
      <div className="flex flex-wrap items-center gap-1">
        <StatusBadge status={status} />
        {r.cached && <StatusBadge status="saved answer" />}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 text-sm text-muted-foreground md:contents">
        <span>
          <span className="md:sr-only">started </span>
          <Time iso={r.started_at} />
        </span>
        <span className="tabular-nums">
          {took && (
            <>
              <span className="md:sr-only">took </span>
              {took}
            </>
          )}
        </span>
        {admin && (
          <Link
            className="ml-auto inline-flex min-h-10 items-center text-primary underline-offset-4 hover:underline md:ml-0 md:min-h-0"
            to={`/admin/runs/${id}/trace`}
          >
            Trace
          </Link>
        )}
      </div>
    </li>
  );
}

export function MyRuns() {
  const { hasRole } = useSession();
  const admin = hasRole("admin");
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
    refetchOnWindowFocus: true,
  });

  const header = <PageHeader title={admin ? "All runs" : "My runs"} description="Newest first." />;
  // fail closed: a failed list shows no rows; only a failed "Load more" keeps what is loaded
  if (q.isError && !q.isFetchNextPageError) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </div>
    );
  }
  const runs = q.data?.pages.flatMap((p) => p.runs) ?? [];
  return (
    <div className="flex flex-col gap-4">
      {header}
      {q.isPending && <TableSkeleton rows={6} cols={4} />}
      {q.isSuccess && runs.length === 0 && (
        <EmptyState
          icon={History}
          title="No runs yet"
          action={
            <Button asChild>
              <Link to="/">Ask a question</Link>
            </Button>
          }
        >
          A run appears here after you ask a question.
        </EmptyState>
      )}
      {runs.length > 0 && (
        <div className="overflow-hidden rounded-lg border bg-card">
          <div
            aria-hidden="true"
            className={cn("hidden border-b bg-muted px-4 py-2.5 text-xs font-semibold text-muted-foreground", admin ? ADMIN_COLS : COLS)}
          >
            <span>Run</span>
            <span>Status</span>
            <span>Started</span>
            <span>Duration</span>
          </div>
          <ul>
            {runs.map((r) => (
              <Row key={r.run_id} r={r} admin={admin} />
            ))}
          </ul>
        </div>
      )}
      {q.isFetchNextPageError && <ErrorState error={q.error} onRetry={() => void q.fetchNextPage()} />}
      {q.hasNextPage && (
        <Button
          variant="outline"
          className="self-start"
          loading={q.isFetchingNextPage}
          onClick={() => void q.fetchNextPage()}
        >
          Load more
        </Button>
      )}
    </div>
  );
}
