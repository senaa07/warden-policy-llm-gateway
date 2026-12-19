import { useState } from "react";
import type { FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import type { AuditVerify, ChatPlanner, HealthMap, Usage } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { JsonText } from "@/components/JsonText";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { AdminError, ConfirmPanel } from "@/pages/admin/AdminLayout";

const REFRESH_MS = 30_000; // sensible: usage and health are glanceable, not live

function Meter({ label, value, max }: { label: string; value: number; max: number }) {
  return (
    <div className="flex flex-col gap-1">
      <p className="text-sm">
        {label}: {value} / {max}
      </p>
      <progress className="w-full max-w-sm" value={value} max={Math.max(max, 1)} />
    </div>
  );
}

function UsageCard() {
  const q = useQuery({
    queryKey: ["admin", "usage"],
    queryFn: ({ signal }) => api<Usage>("/api/v1/admin/usage", { signal }),
    refetchInterval: REFRESH_MS,
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>Claude usage</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {q.isError && <ErrorState error={q.error} />}
        {q.data && (
          <>
            <Meter label="Calls, last 5 h" value={q.data.calls_5h} max={q.data.max_calls_5h} />
            <Meter label="Tokens today" value={q.data.tokens_day} max={q.data.max_tokens_day} />
          </>
        )}
      </CardContent>
    </Card>
  );
}

function HealthCard() {
  const q = useQuery({
    queryKey: ["admin", "health"],
    queryFn: ({ signal }) => api<HealthMap>("/api/v1/admin/health", { signal }),
    refetchInterval: REFRESH_MS,
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>Health</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {q.isError && <ErrorState error={q.error} />}
        {q.data &&
          Object.entries(q.data).map(([svc, st]) => (
            <p key={svc} className="flex items-center gap-2 text-sm">
              <span className="font-mono">{svc}</span>
              <Badge variant={st === "ok" ? "secondary" : "destructive"}>{st}</Badge>
            </p>
          ))}
      </CardContent>
    </Card>
  );
}

function PlannerCard() {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["admin", "planner"],
    queryFn: ({ signal }) => api<ChatPlanner>("/api/v1/admin/settings/chat_planner", { signal }),
  });
  const [pick, setPick] = useState<"local" | "claude" | null>(null);
  const m = useMutation({
    mutationFn: (value: "local" | "claude") =>
      api<unknown>("/api/v1/admin/settings/chat_planner", { method: "PUT", body: { value } }),
    onSuccess: () => setPick(null),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["admin", "planner"] }),
  });
  const shown = pick ?? q.data?.value ?? "local";
  return (
    <Card>
      <CardHeader>
        <CardTitle>Chat planner</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {q.isError && <ErrorState error={q.error} />}
        {q.data && (
          <p>
            Now: {q.data.value}
            {q.data.updated_by ? ` (set by ${q.data.updated_by} at ${q.data.updated_at ?? ""})` : ""}
          </p>
        )}
        <Label htmlFor="planner">Planner for new web runs</Label>
        <select
          id="planner"
          className="h-9 max-w-xs rounded-md border bg-background px-2"
          value={shown}
          onChange={(e) => setPick(e.target.value === "claude" ? "claude" : "local")}
        >
          <option value="local">local</option>
          <option value="claude">claude</option>
        </select>
        {pick !== null && pick !== q.data?.value && (
          <ConfirmPanel
            title={`Switch the planner to ${pick}? New web runs use it.`}
            confirmLabel={`Use ${pick}`}
            pending={m.isPending}
            error={m.error}
            onConfirm={() => m.mutate(pick)}
            onCancel={() => {
              m.reset();
              setPick(null);
            }}
          />
        )}
      </CardContent>
    </Card>
  );
}

function AuditCard() {
  const [runId, setRunId] = useState("");
  const [day, setDay] = useState("");
  const m = useMutation({
    mutationFn: (p: URLSearchParams) => api<AuditVerify>(`/api/v1/admin/audit/verify?${p.toString()}`),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const p = new URLSearchParams();
    if (runId.trim()) p.set("run_id", runId.trim());
    if (day) p.set("day", day);
    m.mutate(p);
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>Audit verify</CardTitle>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="flex max-w-md flex-col gap-2">
          <Label htmlFor="av-run">Run id</Label>
          <Input id="av-run" value={runId} maxLength={100} onChange={(e) => setRunId(e.target.value)} />
          <Label htmlFor="av-day">or day (YYYY-MM-DD)</Label>
          <Input id="av-day" type="date" value={day} onChange={(e) => setDay(e.target.value)} />
          <Button type="submit" className="self-start" disabled={m.isPending || (!runId.trim() && !day)}>
            Verify
          </Button>
        </form>
        {m.isError && <AdminError error={m.error} />}
        {m.isSuccess && <JsonText value={m.data} />}
      </CardContent>
    </Card>
  );
}

export function Platform() {
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">Platform</h1>
      <div className="grid gap-4 md:grid-cols-2">
        <UsageCard />
        <HealthCard />
        <PlannerCard />
        <AuditCard />
      </div>
    </div>
  );
}
