import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldAlert } from "lucide-react";
import { ApiError, api } from "@/api/client";
import type { ToolDef, ToolDiff } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { SuccessNote } from "@/components/ui/success-note";
import { AdminError } from "@/pages/admin/AdminLayout";
import { compactJson, labelLines, schemaRows, valueText } from "@/pages/admin/toolView";

export const toolsUrl = "/api/v1/admin/tools";

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-2 border-t pt-3">
      <h3 className="font-semibold">{title}</h3>
      {children}
    </section>
  );
}

const mono = "font-mono text-xs break-all";

function Block({ title, value }: { title: string; value: unknown }) {
  return (
    <div className="min-w-0 rounded-lg border bg-muted/50 p-2">
      <p className="text-xs font-semibold text-muted-foreground">{title}</p>
      <p className="mt-1 font-mono text-xs break-words whitespace-pre-wrap [overflow-wrap:anywhere]">{valueText(value)}</p>
    </div>
  );
}

function Changes({ d }: { d: ToolDiff }) {
  if (!d.previous) return <p>First version: there is nothing to compare with.</p>;
  if (d.changes.length === 0) return <p>No field changed.</p>;
  return d.changes.map((c) => (
    <div key={c.field} className="flex min-w-0 flex-col gap-1">
      <p className="font-mono text-xs font-semibold">{c.field}</p>
      <div className="grid gap-2 md:grid-cols-2">
        <Block title={`Before (v${d.previous?.version})`} value={c.old} />
        <Block title={`Now (v${d.version})`} value={c.new} />
      </div>
    </div>
  ));
}

function Definition({ c }: { c: NonNullable<ToolDiff["current"]> }) {
  const rows = schemaRows(c.input_schema);
  const lines = labelLines(c.annotation);
  return (
    <>
      <Section title="Description">
        <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <ShieldAlert aria-hidden="true" className="size-4 shrink-0 text-warning" />
          Written by the tool server: untrusted text.
        </p>
        <p className="rounded-lg border border-dashed p-2 break-words whitespace-pre-wrap [overflow-wrap:anywhere]">
          {c.description}
        </p>
      </Section>
      <Section title="Inputs">
        {rows && rows.length > 0 ? (
          <ul className="divide-y rounded-lg border">
            {rows.map((r) => (
              <li key={r.name} className="flex min-w-0 flex-col gap-1 p-2">
                <p className="flex flex-wrap items-center gap-2">
                  <span className={`${mono} font-semibold`}>{r.name}</span>
                  {r.type && <span className="text-xs text-muted-foreground">{r.type}</span>}
                  <Badge variant={r.required ? "secondary" : "outline"}>{r.required ? "required" : "optional"}</Badge>
                </p>
                {r.description && (
                  <p className="text-xs break-words whitespace-pre-wrap [overflow-wrap:anywhere]">{r.description}</p>
                )}
              </li>
            ))}
          </ul>
        ) : rows ? (
          <p>No inputs.</p>
        ) : (
          <p className={mono}>{compactJson(c.input_schema)}</p>
        )}
      </Section>
      <Section title="Labels">
        {lines ? (
          <ul className="list-disc pl-5 [overflow-wrap:anywhere]">
            {lines.map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        ) : (
          <>
            <p className={mono}>{compactJson(c.annotation)}</p>
            <p className={mono}>sinks {compactJson(c.sinks)}</p>
          </>
        )}
      </Section>
    </>
  );
}

export function DiffPanel({ tool, onClose }: { tool: ToolDef; onClose: () => void }) {
  const qc = useQueryClient();
  const path = `${toolsUrl}/${encodeURIComponent(tool.id)}`;
  // never cached across opens: the pinned hashes must be those of this fresh diff
  const diff = useQuery({
    queryKey: ["admin", "tool-diff", tool.id],
    queryFn: ({ signal }) => api<ToolDiff>(`${path}/diff`, { signal }),
    gcTime: 0,
    staleTime: Infinity, // only "Reload diff" refetches: the hashes on screen are the ones approved
    refetchOnReconnect: false,
    refetchOnWindowFocus: false,
  });
  const approve = useMutation({
    // exactly the hashes the diff returned
    mutationFn: (d: ToolDiff) =>
      api<unknown>(`${path}/approve`, {
        method: "POST",
        body: { definition_sha256: d.definition_sha256, annotation_sha256: d.annotation_sha256 ?? "" },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "tools"] }),
  });
  const changed = approve.error instanceof ApiError && approve.error.code === "TOOL_CHANGED";
  const d = diff.data;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="min-w-0 self-center break-all">
          Diff <span className="font-mono">{tool.tool_name}</span> v{tool.version}
        </CardTitle>
        <CardAction>
          <Button variant="outline" size="sm" onClick={onClose}>
            Close
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="flex min-w-0 flex-col gap-3 text-sm">
        {diff.isError && <ErrorState error={diff.error} onRetry={() => void diff.refetch()} />}
        {diff.isPending && (
          // tall, so the panel can be scrolled into place before the diff arrives
          <div className="min-h-96">
            <Skeleton lines={6} />
          </div>
        )}
        {d && (
          <>
            <p className="flex flex-wrap items-center gap-2">
              <StatusBadge status={d.status} />
              <span>{d.previous ? `Compared with v${d.previous.version} (${d.previous.status}).` : "First version."}</span>
            </p>
            <Section title={d.previous ? `What changed since v${d.previous.version}` : "What changed"}>
              <Changes d={d} />
            </Section>
            {d.current && <Definition c={d.current} />}
            <Section title="Fingerprints">
              <p className="text-xs text-muted-foreground">Current definition fingerprint (SHA-256)</p>
              <p className={mono}>{d.definition_sha256}</p>
              <p className="text-xs text-muted-foreground">Current labels fingerprint (SHA-256)</p>
              <p className={mono}>{d.annotation_sha256 ?? "(none)"}</p>
            </Section>
            <Section title="Approval">
              <p className="text-xs text-muted-foreground">
                Approving pins exactly these fingerprints; any later change quarantines the tool and asks again.
              </p>
              {approve.isSuccess && <SuccessNote>Approved.</SuccessNote>}
              {approve.isError &&
                (changed ? (
                  <Alert variant="destructive">
                    <AlertDescription>TOOL_CHANGED: changed since you looked: reload the diff.</AlertDescription>
                  </Alert>
                ) : (
                  <AdminError error={approve.error} />
                ))}
              <div className="flex flex-wrap gap-2">
                <Button loading={approve.isPending} disabled={approve.isSuccess} onClick={() => approve.mutate(d)}>
                  Approve this exact definition
                </Button>
                <Button
                  variant="outline"
                  loading={diff.isFetching}
                  onClick={() => {
                    approve.reset();
                    void diff.refetch();
                  }}
                >
                  Reload diff
                </Button>
              </div>
            </Section>
          </>
        )}
      </CardContent>
    </Card>
  );
}
