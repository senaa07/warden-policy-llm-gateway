import { useEffect } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";
import { ApiError, api } from "@/api/client";
import type { RunView as RunViewData } from "@/api/types";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Answer } from "@/runs/Answer";
import { workingText } from "@/runs/events";
import { agoText, codeText, queueText } from "@/runs/format";
import { RunTimeline } from "@/runs/RunTimeline";
import { useRunEvents } from "@/runs/useRunEvents";

const QUEUE_POLL_MS = 4000; // calm: only while waiting to start
const REFETCH_ON = new Set(["working", "plan", "approval_decided", "answer", "run_ended"]);

// `onAskAgain` is given only where the question text is still known (the Chat page); the API does
// not return the question, so a reloaded run has no "Ask again". The same holds for
// `onConfirmRestricted` (ask again with the local model reading restricted data).
export function RunView({
  runId,
  onAskAgain,
  onConfirmRestricted,
}: {
  runId: string;
  onAskAgain?: () => void;
  onConfirmRestricted?: () => void;
}) {
  const qc = useQueryClient();
  const { events, ended, error } = useRunEvents(runId);
  const run = useQuery({
    queryKey: ["run", runId],
    queryFn: ({ signal }) =>
      api<RunViewData>(`/api/v1/runs/${encodeURIComponent(runId)}`, { signal }),
    // poll only while queued: a started or ended run is driven by the event stream
    refetchInterval: (q) => (q.state.data?.status === "queued" ? QUEUE_POLL_MS : false),
  });
  const cancel = useMutation({
    mutationFn: () =>
      api<unknown>(`/api/v1/runs/${encodeURIComponent(runId)}/cancel`, { method: "POST" }),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["run", runId], exact: true }),
  });
  const alreadyStarted = cancel.error instanceof ApiError && cancel.error.code === "NOT_QUEUED";

  const triggers = events.filter((e) => REFETCH_ON.has(e.kind)).length + (ended ? 1 : 0);
  useEffect(() => {
    if (triggers > 0) void qc.invalidateQueries({ queryKey: ["run", runId], exact: true });
  }, [triggers, qc, runId]);

  const r = run.data;
  const cancelled = r?.error_code === "RUN_CANCELLED";
  const queued = r?.status === "queued";
  const statusText = cancelled ? "cancelled" : r?.status;
  const errText = codeText(r?.error_code);
  // the timeline may already show the firewall's own message for this code: say it once
  const saidInTimeline = errText !== undefined && events.some((e) => e.message === errText);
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
            {r && (
              <span role="status">
                <Badge variant={queued ? "outline" : "secondary"}>{statusText}</Badge>
              </span>
            )}
            {r?.cached && (
              <Badge variant="outline">Saved answer, {agoText(r.cached_at)}</Badge>
            )}
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          {run.isError && <p className="text-destructive">The run could not be loaded.</p>}
          {r?.status === "running" && !ended && workingText(events) !== null && (
            <p role="status">{workingText(events)}</p>
          )}
          {queued && r && (
            <div className="flex flex-col gap-2">
              <p role="status">{queueText()}</p>
              <Button
                variant="outline"
                size="sm"
                className="self-start"
                disabled={cancel.isPending}
                onClick={() => cancel.mutate()}
              >
                Cancel
              </Button>
              {alreadyStarted && (
                <p role="alert">This run has already started, so it could not be cancelled.</p>
              )}
              {cancel.isError && !alreadyStarted && (
                <p role="alert" className="text-destructive">
                  The run could not be cancelled. Try again.
                </p>
              )}
            </div>
          )}
          {r && r.cached && onAskAgain && (
            <Button variant="outline" size="sm" className="self-start" onClick={onAskAgain}>
              Ask again
            </Button>
          )}
          {r?.can_confirm_restricted && onConfirmRestricted && (
            <div className="flex flex-col gap-2">
              <p>
                This answer needs restricted data. Only the local model on this machine will read
                it, and the read is recorded.
              </p>
              <Button variant="outline" size="sm" className="self-start" onClick={onConfirmRestricted}>
                Read restricted data with the local model
              </Button>
            </div>
          )}
          {r && !queued && (
            <>
              {r.cached ? (
                <p>Answered from a saved answer, so no new plan was needed.</p>
              ) : (
                !cancelled && (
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
                  </>
                )
              )}
              {r.error_code && cancelled && <p>{errText}</p>}
              {r.error_code && !cancelled && !saidInTimeline && (
                <p className="text-destructive">
                  {errText ? `${errText} ` : "Ended with "}
                  <span className="font-mono text-xs">{errText ? `(${r.error_code})` : r.error_code}</span>
                </p>
              )}
              {r.approvals.length > 0 && (
                <div>
                  <p className="font-medium">Approvals</p>
                  <ul className="flex flex-col gap-1">
                    {r.approvals.map((a) => (
                      <li key={a.approval_id} className="flex items-center gap-2">
                        <span className="font-mono">{a.tool}</span>
                        <Badge variant="outline">{a.status}</Badge>
                        {a.comment && <span className="whitespace-pre-wrap break-words">Approver: {a.comment}</span>}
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
