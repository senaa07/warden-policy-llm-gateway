import { useState } from "react";
import type { FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleCheck, TriangleAlert } from "lucide-react";
import { api } from "@/api/client";
import type { AuditVerify, CacheStats, ChatPlanner, HealthMap, StageStats, Usage } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { JsonText } from "@/components/JsonText";
import { Alert, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { SuccessNote } from "@/components/ui/success-note";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Time } from "@/components/ui/time";
import { AdminError, ConfirmPanel } from "@/pages/admin/AdminLayout";

const REFRESH_MS = 30_000; // sensible: usage and health are glanceable, not live

// A clock time, not "n minutes ago": it stays right without a re-render between two polls.
function Updated({ at }: { at: number }) {
  if (!at) return null;
  const d = new Date(at);
  return (
    <p className="text-xs text-muted-foreground tabular-nums">
      updated <time dateTime={d.toISOString()} title={d.toISOString()}>{d.toLocaleTimeString()}</time>
    </p>
  );
}

// A native progress element drawn with the tokens (style-src allows no injected styles).
function Bar({ label, value, max }: { label: string; value: number; max: number }) {
  return (
    <progress
      aria-label={label}
      className="h-2 w-full min-w-16 appearance-none overflow-hidden rounded-full bg-muted [&::-moz-progress-bar]:bg-info [&::-webkit-progress-bar]:bg-muted [&::-webkit-progress-value]:bg-info"
      value={Math.min(value, max)}
      max={max}
    />
  );
}

function Meter({ label, value, max }: { label: string; value: number; max: number }) {
  return (
    <div className="flex flex-col gap-1.5">
      <p className="text-sm tabular-nums">
        {label}: <span className="font-semibold">{value} / {max}</span>
      </p>
      <Bar label={label} value={value} max={Math.max(max, 1)} />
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
        <Updated at={q.dataUpdatedAt} />
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {q.isPending && <Skeleton lines={4} />}
        {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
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
        <Updated at={q.dataUpdatedAt} />
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {q.isPending && <Skeleton lines={4} />}
        {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
        {q.data &&
          Object.entries(q.data).map(([svc, st]) => (
            <p key={svc} className="flex items-center justify-between gap-2 text-sm">
              <span className="min-w-0 font-mono break-all">{svc}</span>
              <StatusBadge status={st} />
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
        {q.isPending && <Skeleton lines={3} />}
        {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
        {q.data && (
          <p>
            Now: <span className="font-semibold">{q.data.value}</span>
            {q.data.updated_by && (
              <span className="text-muted-foreground">
                {" "}
                (set by {q.data.updated_by} <Time iso={q.data.updated_at} />)
              </span>
            )}
          </p>
        )}
        <Label htmlFor="planner">Planner for new web runs</Label>
        <select
          id="planner"
          className="h-10 w-full max-w-xs rounded-md border border-input bg-card px-3 text-foreground"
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

function mb(bytes: number): string {
  return `${(bytes / 1_048_576).toFixed(1)} MB`;
}

function Figure({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0 rounded-lg bg-muted p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-lg font-semibold break-words tabular-nums">{value}</p>
    </div>
  );
}

// `configured` is sent by newer servers than the shared type knows.
type Stage = StageStats & { configured?: number };

function Stages({ stages }: { stages: Record<string, Stage> }) {
  const rows = Object.entries(stages);
  const configured = rows.some(([, s]) => s.configured !== undefined);
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Stage</TableHead>
          <TableHead>Limit now</TableHead>
          {configured && <TableHead>Configured</TableHead>}
          <TableHead>Working</TableHead>
          <TableHead>Waiting</TableHead>
          <TableHead>Oldest wait</TableHead>
          <TableHead>Busy</TableHead>
          <TableHead>Retries</TableHead>
          <TableHead>Failed</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map(([name, s]) => (
          <TableRow key={name}>
            <TableCell className="font-mono">{name}</TableCell>
            <TableCell>{s.limit}</TableCell>
            {configured && <TableCell>{s.configured}</TableCell>}
            <TableCell>{s.working}</TableCell>
            <TableCell>{s.waiting}</TableCell>
            <TableCell>{s.waiting > 0 ? `${Math.round(s.oldest_wait_ms / 1000)} s` : "none"}</TableCell>
            <TableCell>
              <div className="flex w-32 items-center gap-2">
                <Bar label={`Stage ${name} busy`} value={s.utilisation} max={1} />
                <span className="w-10 shrink-0 text-right">{Math.round(s.utilisation * 100)}%</span>
              </div>
            </TableCell>
            <TableCell>{s.retries}</TableCell>
            <TableCell className={s.dead > 0 ? "font-semibold text-destructive" : undefined}>{s.dead}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function CacheCard() {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["admin", "cache"],
    queryFn: ({ signal }) => api<CacheStats>("/api/v1/admin/cache", { signal }),
    refetchInterval: REFRESH_MS,
  });
  const [asking, setAsking] = useState(false);
  const clear = useMutation({
    mutationFn: () => api<unknown>("/api/v1/admin/cache/clear", { method: "POST" }),
    onSuccess: () => setAsking(false),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["admin", "cache"] }),
  });
  const d = q.data;
  const asked = d ? d.answers.hits + d.answers.misses : 0;
  const redisDown = d?.enabled === true && d.worker_healthy === null;
  const count = (n: number | null) => (n === null ? "unknown" : String(n));
  return (
    <Card>
      <CardHeader>
        <CardTitle>Cache and queue</CardTitle>
        <Updated at={q.dataUpdatedAt} />
        {d?.enabled && !asking && (
          <CardAction>
            <Button variant="outline" size="sm" onClick={() => setAsking(true)}>
              Clear cache
            </Button>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-col gap-4 text-sm">
        {q.isPending && <Skeleton lines={6} />}
        {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
        {asking && (
          <ConfirmPanel
            title="Clear the cache? Saved answers are dropped and questions run in full again. Nobody is signed out."
            confirmLabel="Clear cache"
            pending={clear.isPending}
            error={clear.error}
            onConfirm={() => clear.mutate()}
            onCancel={() => {
              clear.reset();
              setAsking(false);
            }}
          />
        )}
        {clear.isSuccess && !asking && <SuccessNote>Cache cleared.</SuccessNote>}
        {d && (
          <>
            <div className="grid grid-cols-2 gap-2">
              <Figure label="Runs working now" value={count(d.running)} />
              <Figure label="Runs waiting" value={count(d.waiting)} />
            </div>
            {d.waiting !== null && !!d.parked && <p>{d.parked} of the waiting runs are held behind the same question.</p>}
            {d.stages && (
              <section className="flex min-w-0 flex-col gap-2">
                <h2 className="font-semibold">Queue per stage</h2>
                <Stages stages={d.stages} />
              </section>
            )}
          </>
        )}
        {d && (
          <section className="flex flex-col gap-2">
            <h2 className="font-semibold">Cache</h2>
            {!d.enabled && <p>The cache is switched off. Every question runs in full.</p>}
            {redisDown && (
              <Alert variant="destructive">
                <AlertTitle>The cache server does not answer. Every question runs in full until it is back.</AlertTitle>
              </Alert>
            )}
            {d.enabled && !redisDown && (
              <>
                <p>
                  {d.worker_healthy ? (
                    <Badge variant="success">
                      <CircleCheck aria-hidden="true" />
                      working
                    </Badge>
                  ) : (
                    <Badge variant="warning">
                      <TriangleAlert aria-hidden="true" />
                      not working (answers are not reused)
                    </Badge>
                  )}
                </p>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  <Figure label="Saved answers kept (some may be outdated)" value={count(d.answers.saved)} />
                  <Figure label="Memory used" value={d.memory_bytes === null ? "unknown" : mb(d.memory_bytes)} />
                  <Figure
                    label="Questions answered from a saved answer since the api started"
                    value={
                      asked === 0 ? "no questions yet" : `${Math.round((d.answers.hits / asked) * 100)}% (${d.answers.hits} of ${asked})`
                    }
                  />
                  <Figure label="Reworded questions answered" value={String(d.answers.similar)} />
                </div>
              </>
            )}
            <p className="text-muted-foreground">
              Limits: {d.limits.in_flight_max} runs in flight at most, {d.limits.queue_max} waiting, {d.limits.run_limit} new runs per
              user every {Math.round(d.limits.run_window_s / 60)} min, answers kept {Math.round(d.limits.answer_ttl_s / 3600)} h.
            </p>
          </section>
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
      <CardContent className="flex flex-col gap-3">
        <form onSubmit={submit} className="flex max-w-md flex-col gap-2">
          <Label htmlFor="av-run">Run id</Label>
          <Input id="av-run" value={runId} maxLength={100} onChange={(e) => setRunId(e.target.value)} />
          <Label htmlFor="av-day">or day (YYYY-MM-DD)</Label>
          <Input id="av-day" type="date" value={day} onChange={(e) => setDay(e.target.value)} />
          <Button type="submit" className="self-start" loading={m.isPending} disabled={!runId.trim() && !day}>
            Verify
          </Button>
        </form>
        {m.isError && <AdminError error={m.error} />}
        {m.isSuccess && (
          <>
            {m.data.ok === true && (
              <Alert variant="success">
                <AlertTitle>No break found</AlertTitle>
              </Alert>
            )}
            {m.data.ok === false && (
              <Alert variant="destructive">
                <AlertTitle>Break found</AlertTitle>
              </Alert>
            )}
            <JsonText value={m.data} />
          </>
        )}
      </CardContent>
    </Card>
  );
}

export function Platform() {
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title="Platform" description="Health, usage, queue, cache and settings." />
      <div className="grid gap-4 md:grid-cols-2 [&>*]:min-w-0">
        <HealthCard />
        <UsageCard />
        <div className="md:col-span-2">
          <CacheCard />
        </div>
        <PlannerCard />
        <AuditCard />
      </div>
    </div>
  );
}
