import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, Wrench } from "lucide-react";
import { api } from "@/api/client";
import type { ToolDef, ToolList, ToolSyncResult } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { JsonText } from "@/components/JsonText";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PageHeader } from "@/components/ui/page-header";
import { TableSkeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { SuccessNote } from "@/components/ui/success-note";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AdminError } from "@/pages/admin/AdminLayout";
import { FocusPanel } from "@/pages/admin/FocusPanel";
import { DiffPanel, toolsUrl } from "@/pages/admin/ToolDiff";
import { filterTools, needsReview } from "@/pages/admin/toolView";

function SyncSummary({ result }: { result: ToolSyncResult }) {
  const failures = Object.entries(result.failures ?? {});
  return (
    <div className="flex flex-col gap-2 text-sm">
      <SuccessNote>Sync finished.</SuccessNote>
      <ul className="flex flex-col gap-1">
        {(result.reports ?? []).map((r) => {
          const groups = [
            ["new", r.inserted],
            ["updated", r.updated],
            ["quarantined", r.quarantined],
          ] as const;
          return (
            <li key={r.server} className="break-words">
              <span className="font-semibold">{r.server}</span>:{" "}
              {groups.map(([word, names]) => (
                <span key={word}>
                  {names?.length ?? 0} {word}
                  {names?.length ? ` (${names.join(", ")})` : ""},{" "}
                </span>
              ))}
              {r.unchanged?.length ?? 0} unchanged
            </li>
          );
        })}
      </ul>
      {failures.length > 0 && (
        <Alert variant="destructive">
          <AlertDescription>
            {failures.map(([server, message]) => (
              <p key={server}>
                {server}: sync failed: {message}
              </p>
            ))}
          </AlertDescription>
        </Alert>
      )}
      <details>
        <summary className="cursor-pointer py-1 text-muted-foreground">Raw result</summary>
        <JsonText value={result} />
      </details>
    </div>
  );
}

function ToolRow({ t, open, setOpen }: { t: ToolDef; open: boolean; setOpen: (open: boolean) => void }) {
  return (
    <li className="flex min-w-0 scroll-mt-4 animate-item flex-col gap-3 p-3 sm:px-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 basis-60">
          <p className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm font-semibold break-all">{t.tool_name}</span>
            <StatusBadge status={t.status} />
          </p>
          {t.description && (
            <p className="mt-1 line-clamp-2 text-sm [overflow-wrap:anywhere] text-muted-foreground">{t.description}</p>
          )}
          <dl className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
            {(
              [
                ["Server", t.server],
                ["Version", String(t.version)],
                ["Output confidentiality", t.output_confidentiality],
              ] as const
            ).map(([term, value]) => (
              <div key={term} className="flex gap-1">
                <dt>{term}</dt>
                <dd className="font-medium break-all text-foreground">{value}</dd>
              </div>
            ))}
            <div className="flex items-center gap-1">
              <dt>Risk</dt>
              <dd>
                <StatusBadge status={t.risk} />
              </dd>
            </div>
          </dl>
        </div>
        <Button
          variant="outline"
          aria-expanded={open}
          onClick={(e) => {
            e.currentTarget.focus();
            setOpen(true);
          }}
        >
          Diff
        </Button>
      </div>
      {open && (
        <FocusPanel label={`Diff of ${t.tool_name}`} block="start" className="scroll-mt-24">
          <DiffPanel tool={t} onClose={() => setOpen(false)} />
        </FocusPanel>
      )}
    </li>
  );
}

export function Tools() {
  const qc = useQueryClient();
  const [server, setServer] = useState("");
  const [text, setText] = useState("");
  const [status, setStatus] = useState("all");
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ["admin", "tools"],
    queryFn: ({ signal }) => api<ToolList>(toolsUrl, { signal }),
  });
  const sync = useMutation({
    mutationFn: () => api<ToolSyncResult>(`${toolsUrl}/sync`, { method: "POST", body: { server: server.trim() } }),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["admin", "tools"] }),
  });
  const tools = q.data?.tools ?? [];
  const waiting = tools.filter(needsReview).length;
  const matching = new Set(filterTools(tools, text, status));
  // the tool with the open diff stays listed, also when approving it takes it out of the filter
  const shown = tools.filter((t) => matching.has(t) || t.id === open);
  const others = [...new Set(tools.map((t) => t.status))].filter((s) => s !== "pending_review" && s !== "quarantined");
  const tabs = [
    ["all", "All", tools.length],
    ["review", "Needs review", waiting],
    ...others.map((s) => [s, s.charAt(0).toUpperCase() + s.slice(1), tools.filter((t) => t.status === s).length] as const),
  ] as const;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title="Tools" description="Tool definitions from the tool servers. Only approved ones can be called." />
      <Card>
        <CardContent className="flex flex-col gap-3">
          <form
            className="flex max-w-xl flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (!sync.isPending) sync.mutate();
            }}
          >
            <div className="flex min-w-0 flex-1 basis-48 flex-col gap-1">
              <Label htmlFor="server">Server (empty: all)</Label>
              <Input id="server" value={server} maxLength={100} onChange={(e) => setServer(e.target.value)} />
            </div>
            <Button type="submit" loading={sync.isPending}>
              <RefreshCw aria-hidden="true" />
              Sync
            </Button>
          </form>
          {sync.isError && <AdminError error={sync.error} />}
          {sync.isSuccess && <SyncSummary result={sync.data} />}
        </CardContent>
      </Card>
      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : q.isPending ? (
        <TableSkeleton rows={5} cols={4} />
      ) : tools.length === 0 ? (
        <EmptyState icon={Wrench} title="No tools">
          Run Sync to read the definitions from the tool servers.
        </EmptyState>
      ) : (
        <>
          {waiting > 0 && status !== "review" && (
            <Alert variant="warning">
              <AlertDescription>
                {waiting === 1 ? "1 tool needs a review." : `${waiting} tools need a review.`}
                <Button variant="outline" size="sm" onClick={() => setStatus("review")}>
                  Show only these
                </Button>
              </AlertDescription>
            </Alert>
          )}
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="flex w-full max-w-sm flex-col gap-1">
              <Label htmlFor="tool-filter">Filter by name, server or description</Label>
              <Input id="tool-filter" type="search" value={text} onChange={(e) => setText(e.target.value)} />
            </div>
            <Tabs value={status} onValueChange={setStatus} className="min-w-0">
              <TabsList aria-label="Status">
                {tabs.map(([value, label, count]) => (
                  <TabsTrigger key={value} value={value}>
                    {label} ({count})
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
          </div>
          {shown.length === 0 ? (
            <EmptyState icon={Wrench} title="No tool matches">
              Change or clear the filters.
            </EmptyState>
          ) : (
            <ul className="divide-y rounded-lg border bg-card">
              {shown.map((t) => (
                <ToolRow key={t.id} t={t} open={open === t.id} setOpen={(v) => setOpen(v ? t.id : null)} />
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
