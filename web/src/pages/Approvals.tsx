import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import type { ApprovalList } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";

const STATUSES = ["pending", "approved", "rejected", "expired"] as const;
type Status = (typeof STATUSES)[number];

export function Approvals() {
  const [status, setStatus] = useState<Status>("pending");
  const q = useQuery({
    queryKey: ["approvals", status],
    queryFn: ({ signal }) => api<ApprovalList>(`/api/v1/approvals?status=${status}`, { signal }),
  });
  // a requester's own confirmation is never an approver's business
  const rows = (q.data?.approvals ?? []).filter((a) => a.kind !== "user_confirm");
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">Approvals</h1>
      <Tabs value={status} onValueChange={(v) => setStatus(v as Status)}>
        <TabsList>
          {STATUSES.map((s) => (
            <TabsTrigger key={s} value={s}>
              {s}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      {q.isError && <ErrorState error={q.error} />}
      {q.isPending && <p className="text-sm text-muted-foreground">Loading...</p>}
      {q.isSuccess && rows.length === 0 && (
        <p className="text-sm text-muted-foreground">No {status} approvals.</p>
      )}
      {rows.length > 0 && (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Tool</TableHead>
              <TableHead>Run user</TableHead>
              <TableHead>Expires</TableHead>
              <TableHead>Status</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((a) => (
              <TableRow key={a.id}>
                <TableCell>
                  <Link
                    className="font-mono underline"
                    to={`/approvals/${encodeURIComponent(a.id)}`}
                  >
                    {a.tool}
                  </Link>
                </TableCell>
                <TableCell>{a.run_user}</TableCell>
                <TableCell>{a.expires_at}</TableCell>
                <TableCell>{a.status}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  );
}
