import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api } from "@/api/client";
import type { RunTrace } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RunTimeline } from "@/runs/RunTimeline";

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
  if (ok === true) return <Badge variant="secondary">audit chain intact</Badge>;
  if (ok === false) return <Badge variant="destructive">AUDIT CHAIN BROKEN</Badge>;
  return <Badge variant="outline">audit check unavailable</Badge>;
}

export function Trace() {
  const { runId = "" } = useParams();
  const q = useQuery({
    queryKey: ["admin", "trace", runId],
    queryFn: ({ signal }) => api<RunTrace>(`/api/v1/runs/${encodeURIComponent(runId)}/trace`, { signal }),
  });
  if (q.isError) return <ErrorState error={q.error} />;
  if (q.isPending) return <p className="text-sm text-muted-foreground">Loading...</p>;
  const t = q.data;
  const lf = t.langfuse_url ? safeHttpUrl(t.langfuse_url) : null;
  return (
    <div className="flex flex-col gap-4">
      <h1 className="flex flex-wrap items-center gap-2 text-xl font-semibold">
        Trace <span className="font-mono text-base">{t.run_id}</span>
        <Badge variant="secondary">{t.status}</Badge>
        <Chain ok={t.audit_chain_ok} />
      </h1>
      <p className="flex gap-4 text-sm">
        <span>User {t.user_id}</span>
        <Link className="underline" to={`/runs/${encodeURIComponent(t.run_id)}`}>
          Run view
        </Link>
        {lf && (
          <a className="underline" href={lf} target="_blank" rel="noopener noreferrer">
            Langfuse trace
          </a>
        )}
      </p>
      <Card>
        <CardHeader>
          <CardTitle>Events</CardTitle>
        </CardHeader>
        <CardContent>
          <RunTimeline events={t.run_events} />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Tool calls</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Step</TableHead>
                <TableHead>Tool</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Error</TableHead>
                <TableHead>Executor</TableHead>
                <TableHead>Arguments</TableHead>
                <TableHead>Approval</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {t.tool_calls.map((c) => (
                <TableRow key={c.tool_call_id}>
                  <TableCell>{c.step}</TableCell>
                  <TableCell className="font-mono">{c.tool}</TableCell>
                  <TableCell>{c.status}</TableCell>
                  <TableCell>{c.error_code ?? ""}</TableCell>
                  <TableCell>{c.executor ?? ""}</TableCell>
                  <TableCell>{c.arg_names.join(", ")}</TableCell>
                  <TableCell className="font-mono text-xs">{c.approval_id ?? ""}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Policy decisions</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Seq</TableHead>
                <TableHead>Stage</TableHead>
                <TableHead>Effect</TableHead>
                <TableHead>Reasons</TableHead>
                <TableHead>At</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {t.policy_decisions.map((d) => (
                <TableRow key={d.id}>
                  <TableCell>{d.chain_seq}</TableCell>
                  <TableCell>{d.stage}</TableCell>
                  <TableCell>
                    <Badge variant={d.effect === "deny" ? "destructive" : "outline"}>{d.effect}</Badge>
                  </TableCell>
                  <TableCell>{d.reasons.join("; ")}</TableCell>
                  <TableCell>{d.decided_at ?? ""}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Approvals</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Approval</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Requested from</TableHead>
                <TableHead>Decided by</TableHead>
                <TableHead>Decided at</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {t.approvals.map((a) => (
                <TableRow key={a.approval_id}>
                  <TableCell className="font-mono text-xs">{a.approval_id}</TableCell>
                  <TableCell>{a.status}</TableCell>
                  <TableCell>{a.requested_from ?? ""}</TableCell>
                  <TableCell>{a.decided_by ?? ""}</TableCell>
                  <TableCell>{a.decided_at ?? ""}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
