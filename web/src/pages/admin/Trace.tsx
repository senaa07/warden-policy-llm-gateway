import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ExternalLink } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { api } from "@/api/client";
import type { RunTrace, TraceApproval, TraceDecision, TraceToolCall } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { Time } from "@/components/ui/time";
import type { Ref } from "@/runs/events";
import { codeText } from "@/runs/format";
import { RefBadges, RunTimeline } from "@/runs/RunTimeline";

// Only an http(s) URL from the API becomes a link.
function safeHttpUrl(raw: string): string | null {
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : null;
  } catch {
    return null;
  }
}

function Chain({ ok }: { ok: boolean | null }) {
  if (ok === true)
    return (
      <Alert variant="success">
        <AlertTitle>audit chain intact</AlertTitle>
        <AlertDescription>Every recorded decision of this run matches its hash.</AlertDescription>
      </Alert>
    );
  if (ok === false)
    return (
      <Alert variant="destructive" className="border-2 border-destructive">
        <AlertTitle className="text-base">AUDIT CHAIN BROKEN</AlertTitle>
        <AlertDescription>The recorded decisions do not match their hashes. Do not rely on this trace.</AlertDescription>
      </Alert>
    );
  return (
    <Alert variant="warning">
      <AlertTitle>audit check unavailable</AlertTitle>
      <AlertDescription>The chain could not be checked just now.</AlertDescription>
    </Alert>
  );
}

function Section({ title, count, empty, children }: { title: string; count: number; empty: string; children: ReactNode }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent>{count === 0 ? <p className="text-sm text-muted-foreground">{empty}</p> : children}</CardContent>
    </Card>
  );
}

// label and value pairs; an empty value is left out
function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[minmax(0,10rem)_1fr]">
      {items
        .filter(([, v]) => v !== null && v !== "")
        .map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-muted-foreground">{k}</dt>
            <dd className="min-w-0 break-words">{v}</dd>
          </div>
        ))}
    </dl>
  );
}

const mono = (v: string | null) => v && <code className="font-mono text-xs break-all">{v}</code>;

function Decisions({ decisions, calls }: { decisions: TraceDecision[]; calls: TraceToolCall[] }) {
  const tools = new Map(calls.map((c) => [c.tool_call_id, c.tool]));
  return (
    <ol className="ml-2 flex flex-col border-l-2">
      {[...decisions]
        .sort((a, b) => a.chain_seq - b.chain_seq)
        .map((d) => (
          <li key={d.id} className="relative flex flex-col gap-1 pb-4 pl-5 text-sm last:pb-0">
            <span aria-hidden="true" className="absolute top-1.5 -left-[7px] size-3 rounded-full border-2 border-input bg-card" />
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="text-xs text-muted-foreground tabular-nums">#{d.chain_seq}</span>
              <span className="font-mono font-medium break-all">{d.tool_call_id && tools.get(d.tool_call_id)}</span>
              <StatusBadge status={d.effect} />
              <span className="text-xs text-muted-foreground">stage {d.stage}</span>
              <Time iso={d.decided_at} className="text-xs text-muted-foreground" />
            </div>
            {d.reasons.length > 0 && (
              <ul className="flex flex-col gap-0.5">
                {d.reasons.map((r, i) => (
                  <li key={i} className="break-words">
                    <code className="font-mono text-xs">{r}</code>
                    {codeText(r) && <span className="text-muted-foreground"> — {codeText(r)}</span>}
                  </li>
                ))}
              </ul>
            )}
            <details>
              <summary className="cursor-pointer py-1 text-xs text-muted-foreground">Hash and ids</summary>
              <Facts
                items={[
                  ["Row hash", mono(d.row_hash)],
                  ["Decision", mono(d.id)],
                  ["Tool call", mono(d.tool_call_id)],
                ]}
              />
            </details>
          </li>
        ))}
    </ol>
  );
}

function ToolCalls({ calls, refs }: { calls: TraceToolCall[]; refs: Map<string, Ref> }) {
  return (
    <ul className="flex flex-col divide-y">
      {calls.map((c) => {
        const out = c.output_value_id ? refs.get(c.output_value_id) : undefined;
        return (
          <li key={c.tool_call_id} className="flex flex-col gap-2 py-3 text-sm first:pt-0 last:pb-0">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="text-xs text-muted-foreground">Step {c.step}</span>
              <span className="font-mono font-medium break-all">{c.tool}</span>
              <StatusBadge status={c.status} />
              {c.error_code && <code className="font-mono text-xs break-all text-destructive">{c.error_code}</code>}
            </div>
            <Facts
              items={[
                ["Executor", c.executor],
                ["Arguments", c.arg_names.join(", ")],
                ["Approval", mono(c.approval_id)],
                ["Value", mono(c.output_value_id)],
                ["Labels", out ? <RefBadges r={out} /> : null],
              ]}
            />
          </li>
        );
      })}
    </ul>
  );
}

function Approvals({ approvals }: { approvals: TraceApproval[] }) {
  return (
    <ul className="flex flex-col divide-y">
      {approvals.map((a) => (
        <li key={a.approval_id} className="flex flex-col gap-2 py-3 text-sm first:pt-0 last:pb-0">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            {mono(a.approval_id)}
            <StatusBadge status={a.status} />
          </div>
          <Facts
            items={[
              ["Requested from", a.requested_from],
              ["Decided by", a.decided_by],
              ["Decided at", a.decided_at && <Time iso={a.decided_at} mode="local" />],
            ]}
          />
        </li>
      ))}
    </ul>
  );
}

export function Trace() {
  const { runId = "" } = useParams();
  const q = useQuery({
    queryKey: ["admin", "trace", runId],
    queryFn: ({ signal }) => api<RunTrace>(`/api/v1/runs/${encodeURIComponent(runId)}/trace`, { signal }),
  });
  const t = q.data;
  const lf = t?.langfuse_url ? safeHttpUrl(t.langfuse_url) : null;
  const header = (
    <PageHeader
      title={
        <>
          Trace <span className="font-mono text-base break-all">{t?.run_id ?? runId}</span>
          {t && <StatusBadge status={t.status} />}
        </>
      }
      description={t && `User ${t.user_id}`}
      actions={
        <>
          <Button asChild variant="outline" size="sm">
            <Link to={`/runs/${encodeURIComponent(runId)}`}>
              <ArrowLeft aria-hidden="true" />
              Run view
            </Link>
          </Button>
          {lf && (
            <Button asChild variant="outline" size="sm">
              <a href={lf} target="_blank" rel="noopener noreferrer">
                <ExternalLink aria-hidden="true" />
                Langfuse trace
              </a>
            </Button>
          )}
        </>
      }
    />
  );
  if (q.isError || !t)
    return (
      <div className="flex flex-col gap-4">
        {header}
        {q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : (
          <Card>
            <CardContent>
              <Skeleton lines={6} className="h-6" />
            </CardContent>
          </Card>
        )}
      </div>
    );
  const refs = new Map(t.run_events.flatMap((e) => e.refs).map((r) => [r.value_id, r]));
  return (
    <div className="flex flex-col gap-4">
      {header}
      <Chain ok={t.audit_chain_ok} />
      <Section title="Policy decisions" count={t.policy_decisions.length} empty="No decisions were recorded.">
        <Decisions decisions={t.policy_decisions} calls={t.tool_calls} />
      </Section>
      <Section title="Tool calls" count={t.tool_calls.length} empty="No tool was called.">
        <ToolCalls calls={t.tool_calls} refs={refs} />
      </Section>
      <Section title="Approvals" count={t.approvals.length} empty="No approval was needed.">
        <Approvals approvals={t.approvals} />
      </Section>
      <Card>
        <CardHeader>
          <CardTitle>Events</CardTitle>
        </CardHeader>
        <CardContent>
          <RunTimeline events={t.run_events} />
        </CardContent>
      </Card>
    </div>
  );
}
