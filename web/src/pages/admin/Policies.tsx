import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import type { PolicyBundle, PolicyList } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
    <li className="flex flex-col gap-2 rounded-md border p-2 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono">{String(b.version)}</span>
        <Badge variant={active ? "secondary" : "outline"}>{b.status}</Badge>
        <span className="font-mono text-xs">{b.sha256.slice(0, 16)}</span>
        <span className="text-xs text-muted-foreground">{b.activated_at ?? "never activated"}</span>
        {!active && (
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

export function Policies() {
  const q = useQuery({
    queryKey: ["admin", "policies"],
    queryFn: ({ signal }) => api<PolicyList>("/api/v1/admin/policies", { signal }),
  });
  if (q.isError) return <ErrorState error={q.error} />;
  const groups = new Map<string, PolicyBundle[]>();
  for (const b of q.data?.policies ?? []) groups.set(b.name, [...(groups.get(b.name) ?? []), b]);
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">Policies</h1>
      {q.isPending && <p className="text-sm text-muted-foreground">Loading...</p>}
      {[...groups].map(([name, versions]) => (
        <Card key={name}>
          <CardHeader>
            <CardTitle className="font-mono text-base">{name}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-2">
              {versions.map((b) => (
                <Version key={`${b.name}@${String(b.version)}`} b={b} />
              ))}
            </ul>
          </CardContent>
        </Card>
      ))}
    </div>
  );
}
