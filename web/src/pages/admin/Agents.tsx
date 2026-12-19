import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import type { AdminAgent, AdminAgentList } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ConfirmPanel } from "@/pages/admin/AdminLayout";

function AgentRow({ a }: { a: AdminAgent }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const action = a.suspended_at ? "restore" : "revoke";
  const m = useMutation({
    mutationFn: (reason: string) =>
      api<unknown>(`/api/v1/admin/agents/${encodeURIComponent(a.id)}/${action}`, {
        method: "POST",
        body: { reason },
      }),
    onSuccess: () => setOpen(false),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["admin", "agents"] }),
  });
  return (
    <>
      <TableRow>
        <TableCell className="font-mono">{a.id}</TableCell>
        <TableCell>{a.owner_id ?? ""}</TableCell>
        <TableCell>{a.purpose ?? ""}</TableCell>
        <TableCell>{a.policy_bundle_id ?? ""}</TableCell>
        <TableCell>
          {a.suspended_at ? <Badge variant="destructive">revoked {a.suspended_at}</Badge> : <Badge variant="secondary">active</Badge>}
        </TableCell>
        <TableCell>
          <Button variant="outline" size="sm" onClick={() => setOpen(true)}>
            {a.suspended_at ? "Restore" : "Revoke"}
          </Button>
        </TableCell>
      </TableRow>
      {open && (
        <TableRow>
          <TableCell colSpan={6}>
            <div className="max-w-xl">
              <ConfirmPanel
                title={action === "revoke" ? `Revoke ${a.id}? Its calls are denied at once.` : `Restore ${a.id}?`}
                confirmLabel={action === "revoke" ? "Revoke agent" : "Restore agent"}
                withReason
                pending={m.isPending}
                error={m.error}
                onConfirm={(r) => m.mutate(r)}
                onCancel={() => {
                  m.reset();
                  setOpen(false);
                }}
              />
            </div>
          </TableCell>
        </TableRow>
      )}
    </>
  );
}

export function Agents() {
  const q = useQuery({
    queryKey: ["admin", "agents"],
    queryFn: ({ signal }) => api<AdminAgentList>("/api/v1/admin/agents", { signal }),
  });
  if (q.isError) return <ErrorState error={q.error} />;
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">Agents</h1>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Id</TableHead>
            <TableHead>Owner</TableHead>
            <TableHead>Purpose</TableHead>
            <TableHead>Policy bundle</TableHead>
            <TableHead>State</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {(q.data?.agents ?? []).map((a) => (
            <AgentRow key={a.id} a={a} />
          ))}
        </TableBody>
      </Table>
      {q.isPending && <p className="text-sm text-muted-foreground">Loading...</p>}
    </div>
  );
}
