import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ScrollText } from "lucide-react";
import { api } from "@/api/client";
import type { PolicyBundle, PolicyList } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { Time } from "@/components/ui/time";
import { ConfirmPanel } from "@/pages/admin/AdminLayout";

function Version({ b }: { b: PolicyBundle }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const m = useMutation({
    mutationFn: () =>
      api<unknown>(`/api/v1/admin/policies/${encodeURIComponent(b.name)}/activate`, {
        method: "POST",
        body: { version: String(b.version) },
      }),
    onSuccess: () => setOpen(false),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["admin", "policies"] }),
  });
  const active = b.status === "active";
  return (
    <li className="flex flex-col gap-2 py-2 text-sm first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="font-medium">
          Version <span className="font-mono">{String(b.version)}</span>
        </span>
        <StatusBadge status={b.status} />
        <code className="font-mono text-xs break-all text-muted-foreground" title={b.sha256}>
          {b.sha256.slice(0, 16)}
        </code>
        <span className="text-xs text-muted-foreground">
          {b.activated_at ? (
            <>
              activated <Time iso={b.activated_at} />
            </>
          ) : (
            "never activated"
          )}
        </span>
        {!active && !open && (
          <Button variant="outline" size="sm" className="ml-auto" onClick={() => setOpen(true)}>
            Activate
          </Button>
        )}
      </div>
      {open && (
        <ConfirmPanel
          title={`Activate ${b.name} version ${String(b.version)}? This replaces the live policy and may be an older version.`}
          confirmLabel="Activate this version"
          pending={m.isPending}
          error={m.error}
          onConfirm={() => m.mutate()}
          onCancel={() => {
            m.reset();
            setOpen(false);
          }}
        />
      )}
    </li>
  );
}

function Versions({ list }: { list: PolicyBundle[] }) {
  return (
    <ul className="flex flex-col divide-y">
      {list.map((b) => (
        <Version key={`${b.name}@${String(b.version)}`} b={b} />
      ))}
    </ul>
  );
}

function Bundle({ name, versions }: { name: string; versions: PolicyBundle[] }) {
  const current = versions.filter((b) => b.status === "active");
  const others = versions.filter((b) => b.status !== "active");
  return (
    <Card>
      <CardHeader>
        <CardTitle className="font-mono break-all">{name}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {current.length > 0 ? (
          <div className="rounded-lg border border-success/40 p-3">
            <Versions list={current} />
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">No version is active.</p>
        )}
        {others.length > 0 && (
          <div className="flex flex-col gap-2 px-3">
            <h2 className="text-xs font-semibold text-muted-foreground">Other versions</h2>
            <Versions list={others} />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function Policies() {
  const q = useQuery({
    queryKey: ["admin", "policies"],
    queryFn: ({ signal }) => api<PolicyList>("/api/v1/admin/policies", { signal }),
  });
  const groups = new Map<string, PolicyBundle[]>();
  for (const b of q.data?.policies ?? []) groups.set(b.name, [...(groups.get(b.name) ?? []), b]);
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title="Policies" description="Policy bundles. The active version decides what is allowed." />
      {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
      {q.isPending && (
        <Card>
          <CardContent>
            <Skeleton lines={4} className="h-6" />
          </CardContent>
        </Card>
      )}
      {!q.isError && q.isSuccess && groups.size === 0 && (
        <EmptyState icon={ScrollText} title="No policy bundles.">
          Load a bundle into the firewall, then activate it here.
        </EmptyState>
      )}
      {!q.isError && [...groups].map(([name, versions]) => <Bundle key={name} name={name} versions={versions} />)}
    </div>
  );
}
