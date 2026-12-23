import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, Stamp } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import type { ApprovalList, ApprovalView } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { TimeLeft } from "@/approvals/TimeLeft";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { TableSkeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Time } from "@/components/ui/time";

const STATUSES = ["pending", "approved", "rejected", "expired"] as const;
type Status = (typeof STATUSES)[number];

function Row({ a }: { a: ApprovalView }) {
  return (
    <li className="relative flex animate-item items-center gap-3 border-t px-4 py-3 first:border-t-0 hover:bg-muted/60">
      <div className="flex min-w-0 flex-1 flex-col gap-1.5 sm:flex-row sm:items-center sm:gap-4">
        <div className="min-w-0 flex-1">
          {/* the link covers the row: one large target */}
          <Link
            className="font-mono text-sm font-medium break-all text-primary underline-offset-4 after:absolute after:inset-0 hover:underline"
            to={`/approvals/${encodeURIComponent(a.id)}`}
          >
            {a.tool}
          </Link>
          <p className="truncate text-sm text-muted-foreground">asked by {a.run_user}</p>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          {a.status === "pending" ? (
            <TimeLeft expires={a.expires_at} />
          ) : (
            <span className="text-sm text-muted-foreground">
              {a.decided_by ? `by ${a.decided_by} ` : ""}
              <Time iso={a.decided_at ?? a.expires_at} className="relative" />
            </span>
          )}
          <StatusBadge status={a.status} />
        </div>
      </div>
      <ChevronRight aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
    </li>
  );
}

export function Approvals() {
  const [status, setStatus] = useState<Status>("pending");
  const q = useQuery({
    queryKey: ["approvals", status],
    queryFn: ({ signal }) => api<ApprovalList>(`/api/v1/approvals?status=${status}`, { signal }),
    refetchOnWindowFocus: true,
  });
  // a requester's own confirmation is never an approver's business
  const rows = (q.data?.approvals ?? []).filter((a) => a.kind !== "user_confirm");
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title="Approvals" description="Actions that wait for, or had, a second decision." />
      <Tabs value={status} onValueChange={(v) => setStatus(v as Status)}>
        <TabsList>
          {STATUSES.map((s) => (
            <TabsTrigger key={s} value={s}>
              {s}
            </TabsTrigger>
          ))}
        </TabsList>
        {/* keeps its height while a tab loads, so the page does not jump */}
        <TabsContent key={status} value={status} className="min-h-72 animate-enter">
          {q.isError ? (
            <ErrorState error={q.error} onRetry={() => void q.refetch()} />
          ) : q.isPending ? (
            <TableSkeleton rows={4} cols={3} />
          ) : rows.length === 0 ? (
            <EmptyState icon={Stamp} title={`No ${status} approvals.`}>
              {status === "pending"
                ? "Nothing waits for a decision. New requests appear here."
                : "Choose another tab to see other requests."}
            </EmptyState>
          ) : (
            <ul className="overflow-hidden rounded-lg border bg-card">
              {rows.map((a) => (
                <Row key={a.id} a={a} />
              ))}
            </ul>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}
