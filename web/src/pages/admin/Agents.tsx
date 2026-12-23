import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot } from "lucide-react";
import { api } from "@/api/client";
import type { AdminAgent, AdminAgentList } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { TableSkeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { SuccessNote } from "@/components/ui/success-note";
import { Time } from "@/components/ui/time";
import { ConfirmPanel } from "@/pages/admin/AdminLayout";
import { FocusPanel } from "@/pages/admin/FocusPanel";

function AgentRow({ a, open, setOpen }: { a: AdminAgent; open: boolean; setOpen: (open: boolean) => void }) {
  const qc = useQueryClient();
  const action = a.suspended_at ? "restore" : "revoke";
  const m = useMutation({
    mutationFn: (v: { action: "revoke" | "restore"; reason: string }) =>
      api<unknown>(`/api/v1/admin/agents/${encodeURIComponent(a.id)}/${v.action}`, {
        method: "POST",
        body: { reason: v.reason },
      }),
    onSuccess: () => setOpen(false),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["admin", "agents"] }),
  });
  return (
    <li className="flex animate-item flex-col gap-3 p-3 sm:px-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 basis-60">
          <p className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm font-semibold break-all">{a.id}</span>
            <StatusBadge status={a.suspended_at ? "revoked" : "active"} />
            {a.suspended_at && <Time iso={a.suspended_at} className="text-xs text-muted-foreground" />}
          </p>
          {a.purpose && <p className="mt-1 text-sm break-words">{a.purpose}</p>}
          <dl className="mt-1 flex flex-wrap gap-x-4 text-xs text-muted-foreground">
            <div className="flex gap-1">
              <dt>Owner</dt>
              <dd className="font-medium break-all text-foreground">{a.owner_id ?? "none"}</dd>
            </div>
            <div className="flex gap-1">
              <dt>Policy bundle</dt>
              <dd className="font-medium break-all text-foreground">{a.policy_bundle_id ?? "none"}</dd>
            </div>
          </dl>
        </div>
        <Button
          variant="outline"
          className={a.suspended_at ? undefined : "text-destructive hover:text-destructive"}
          aria-expanded={open}
          onClick={(e) => {
            e.currentTarget.focus();
            m.reset();
            setOpen(true);
          }}
        >
          {a.suspended_at ? "Restore" : "Revoke"}
        </Button>
      </div>
      {open && (
        <FocusPanel label={`${action} ${a.id}`} className="max-w-xl">
          <ConfirmPanel
            title={action === "revoke" ? `Revoke ${a.id}? Its calls are denied at once.` : `Restore ${a.id}?`}
            confirmLabel={action === "revoke" ? "Revoke agent" : "Restore agent"}
            withReason
            safe={action === "restore"}
            pending={m.isPending}
            error={m.error}
            onConfirm={(reason) => m.mutate({ action, reason })}
            onCancel={() => {
              m.reset();
              setOpen(false);
            }}
          />
        </FocusPanel>
      )}
      {m.isSuccess && !open && (
        <SuccessNote>{m.variables.action === "revoke" ? "Agent revoked." : "Agent restored."}</SuccessNote>
      )}
    </li>
  );
}

export function Agents() {
  const [open, setOpen] = useState<string | null>(null); // one panel at a time: its field id is fixed
  const q = useQuery({
    queryKey: ["admin", "agents"],
    queryFn: ({ signal }) => api<AdminAgentList>("/api/v1/admin/agents", { signal }),
  });
  const agents = q.data?.agents ?? [];
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title="Agents" description="Who each agent acts for. A revoked agent's calls are denied." />
      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : q.isPending ? (
        <TableSkeleton rows={4} cols={3} />
      ) : agents.length === 0 ? (
        <EmptyState icon={Bot} title="No agents">
          Agents appear here once they are registered with the gateway.
        </EmptyState>
      ) : (
        <ul className="divide-y rounded-lg border bg-card">
          {agents.map((a) => (
            <AgentRow key={a.id} a={a} open={open === a.id} setOpen={(v) => setOpen(v ? a.id : null)} />
          ))}
        </ul>
      )}
    </div>
  );
}
