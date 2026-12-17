import { useEffect } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";
import { api } from "@/api/client";
import type { RunView as RunViewData } from "@/api/types";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Answer } from "@/runs/Answer";
import { RunTimeline } from "@/runs/RunTimeline";
import { useRunEvents } from "@/runs/useRunEvents";

const REFETCH_ON = new Set(["plan", "approval_decided", "answer", "run_ended"]);

export function RunView({ runId }: { runId: string }) {
  const qc = useQueryClient();
  const { events, ended, error } = useRunEvents(runId);
  const run = useQuery({
    queryKey: ["run", runId],
    queryFn: ({ signal }) =>
      api<RunViewData>(`/api/v1/runs/${encodeURIComponent(runId)}`, { signal }),
  });

  const triggers = events.filter((e) => REFETCH_ON.has(e.kind)).length + (ended ? 1 : 0);
  useEffect(() => {
    if (triggers > 0) void qc.invalidateQueries({ queryKey: ["run", runId], exact: true });
  }, [triggers, qc, runId]);

  const r = run.data;
  return (
    <div className="flex flex-col gap-4">
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            Run
            {r && <Badge variant="secondary">{r.status}</Badge>}
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          {run.isError && <p className="text-destructive">The run could not be loaded.</p>}
          {r && (
            <>
              <p>
                Planner model:{" "}
                <span className="font-mono">{r.planner_model ?? "not planned yet"}</span>
              </p>
              <div>
                <p className="font-medium">Plan</p>
                {r.plan_tools.length === 0 ? (
                  <p className="text-muted-foreground">No plan yet.</p>
                ) : (
                  <ol className="list-decimal pl-5">
                    {r.plan_tools.map((t, i) => (
                      <li key={`${i}-${t}`} className="font-mono">
                        {t}
                      </li>
                    ))}
                  </ol>
                )}
              </div>
              {r.error_code && <p className="text-destructive">Ended with {r.error_code}</p>}
              {r.approvals.length > 0 && (
                <div>
                  <p className="font-medium">Approvals</p>
                  <ul className="flex flex-col gap-1">
                    {r.approvals.map((a) => (
                      <li key={a.approval_id} className="flex items-center gap-2">
                        <span className="font-mono">{a.tool}</span>
                        <Badge variant="outline">{a.status}</Badge>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>
      {r && r.answer_parts.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Answer</CardTitle>
          </CardHeader>
          <CardContent>
            <Answer runId={runId} parts={r.answer_parts} />
          </CardContent>
        </Card>
      )}
      <Card>
        <CardHeader>
          <CardTitle>Timeline</CardTitle>
        </CardHeader>
        <CardContent>
          <RunTimeline events={events} />
        </CardContent>
      </Card>
    </div>
  );
}

// The /runs/:runId route; the key makes another run a fresh stream.
export function RunRoute() {
  const { runId } = useParams();
  if (!runId) return null;
  return <RunView key={runId} runId={runId} />;
}
