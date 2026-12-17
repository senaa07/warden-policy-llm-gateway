import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api } from "@/api/client";
import type { ToolDef, ToolDiff, ToolList, ToolSyncResult } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { JsonText } from "@/components/JsonText";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { AdminError } from "@/pages/admin/AdminLayout";
import { compactJson, labelLines, schemaRows } from "@/pages/admin/toolView";

const base = "/api/v1/admin/tools";

function Definition({ d }: { d: ToolDiff }) {
  const c = d.current;
  if (!c) return null;
  const rows = schemaRows(c.input_schema);
  const lines = labelLines(c.annotation);
  return (
    <>
      <section className="flex flex-col gap-1">
        <h3 className="font-medium">Description</h3>
        <p className="text-xs text-muted-foreground">Written by the tool server: untrusted text.</p>
        <p className="whitespace-pre-wrap">{c.description}</p>
      </section>
      <section className="flex flex-col gap-1">
        <h3 className="font-medium">Inputs</h3>
        {rows && rows.length > 0 ? (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Required</TableHead>
                <TableHead>Description</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r) => (
                <TableRow key={r.name}>
                  <TableCell className="font-mono">{r.name}</TableCell>
                  <TableCell>{r.type}</TableCell>
                  <TableCell>{r.required ? "yes" : "no"}</TableCell>
                  <TableCell className="whitespace-pre-wrap">{r.description}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : rows ? (
          <p>No inputs.</p>
        ) : (
          <p className="font-mono text-xs break-all">{compactJson(c.input_schema)}</p>
        )}
      </section>
      <section className="flex flex-col gap-1">
        <h3 className="font-medium">Labels</h3>
        {lines ? (
          <ul className="list-disc pl-5">
            {lines.map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        ) : (
          <p className="font-mono text-xs break-all">{compactJson(c.annotation)}</p>
        )}
        {!lines && <p className="font-mono text-xs break-all">sinks {compactJson(c.sinks)}</p>}
      </section>
    </>
  );
}

function DiffCard({ tool, onClose }: { tool: ToolDef; onClose: () => void }) {
  const qc = useQueryClient();
  const path = `${base}/${encodeURIComponent(tool.id)}`;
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
        <CardTitle className="flex items-center gap-2">
          Diff <span className="font-mono text-base">{tool.tool_name}</span> v{tool.version}
          <Button variant="outline" size="sm" className="ml-auto" onClick={onClose}>
            Close
          </Button>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {diff.isError && <ErrorState error={diff.error} />}
        {diff.isPending && <p className="text-muted-foreground">Loading...</p>}
        {d && (
          <>
            <p>
              Status {d.status}.{" "}
              {d.previous ? `Compared with v${d.previous.version} (${d.previous.status}).` : "First version."}
            </p>
            <Definition d={d} />
            {d.previous && d.changes.length > 0 && (
              <section className="flex flex-col gap-2">
                <h3 className="font-medium">What changed since v{d.previous.version}</h3>
                {d.changes.map((c) => (
                  <p key={c.field} className="break-all">
                    <span className="font-medium">{c.field}</span>: <span className="font-mono text-xs">{compactJson(c.old)}</span>{" "}
                    {"\u2192"} <span className="font-mono text-xs">{compactJson(c.new)}</span>
                  </p>
                ))}
              </section>
            )}
            {d.changes.length === 0 && d.previous && <p>No field changed.</p>}
            <section className="flex flex-col gap-1">
              <h3 className="font-medium">Fingerprints</h3>
              <p className="text-xs">Current definition fingerprint (SHA-256)</p>
              <p className="font-mono text-xs break-all">{d.definition_sha256}</p>
              <p className="text-xs">Current labels fingerprint (SHA-256)</p>
              <p className="font-mono text-xs break-all">{d.annotation_sha256 ?? "(none)"}</p>
              <p className="text-xs text-muted-foreground">
                Approving pins exactly these fingerprints; any later change quarantines the tool and asks again.
              </p>
            </section>
            {approve.isSuccess && <p>Approved.</p>}
            {approve.isError &&
              (changed ? (
                <p className="font-medium text-destructive">
                  TOOL_CHANGED: changed since you looked: reload the diff.
                </p>
              ) : (
                <AdminError error={approve.error} />
              ))}
            <div className="flex gap-2">
              <Button disabled={approve.isPending || approve.isSuccess} onClick={() => approve.mutate(d)}>
                Approve this exact definition
              </Button>
              <Button
                variant="outline"
                onClick={() => {
                  approve.reset();
                  void diff.refetch();
                }}
              >
                Reload diff
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

export function Tools() {
  const qc = useQueryClient();
  const [server, setServer] = useState("");
  const [open, setOpen] = useState<ToolDef | null>(null);
  const q = useQuery({
    queryKey: ["admin", "tools"],
    queryFn: ({ signal }) => api<ToolList>(base, { signal }),
  });
  const sync = useMutation({
    mutationFn: () => api<ToolSyncResult>(`${base}/sync`, { method: "POST", body: { server: server.trim() } }),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["admin", "tools"] }),
  });
  if (q.isError) return <ErrorState error={q.error} />;
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">Tools</h1>
      <div className="flex max-w-xl items-end gap-2">
        <div className="flex flex-1 flex-col gap-1">
          <Label htmlFor="server">Server (empty: all)</Label>
          <Input id="server" value={server} maxLength={100} onChange={(e) => setServer(e.target.value)} />
        </div>
        <Button disabled={sync.isPending} onClick={() => sync.mutate()}>
          Sync
        </Button>
      </div>
      {sync.isError && <AdminError error={sync.error} />}
      {sync.isSuccess && <JsonText value={sync.data} />}
      {open && <DiffCard key={open.id} tool={open} onClose={() => setOpen(null)} />}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Tool</TableHead>
            <TableHead>Server</TableHead>
            <TableHead>Version</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Risk</TableHead>
            <TableHead>Output confidentiality</TableHead>
            <TableHead>Description</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {(q.data?.tools ?? []).map((t) => (
            <TableRow key={t.id}>
              <TableCell className="font-mono">{t.tool_name}</TableCell>
              <TableCell>{t.server}</TableCell>
              <TableCell>{t.version}</TableCell>
              <TableCell>
                <Badge variant={t.status === "approved" ? "secondary" : "outline"}>{t.status}</Badge>
              </TableCell>
              <TableCell>{t.risk}</TableCell>
              <TableCell>{t.output_confidentiality}</TableCell>
              <TableCell className="max-w-md whitespace-pre-wrap">{t.description}</TableCell>
              <TableCell>
                <Button variant="outline" size="sm" onClick={() => setOpen(t)}>
                  Diff
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {q.isPending && <p className="text-sm text-muted-foreground">Loading...</p>}
    </div>
  );
}
