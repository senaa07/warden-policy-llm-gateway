import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";
import { ApiError, api } from "@/api/client";
import type { RunView as RunViewData } from "@/api/types";
import { useSession } from "@/auth/session";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Answer } from "@/runs/Answer";
import { ConfirmCard } from "@/runs/ConfirmCard";
import { DetailsForm } from "@/runs/DetailsForm";
import { OutcomeLabel, UnknownWarning } from "@/runs/Outcome";
import { workingText } from "@/runs/events";
import { agoText, codeText, queueText } from "@/runs/format";
import { RunTimeline } from "@/runs/RunTimeline";
import { useRunEvents } from "@/runs/useRunEvents";

const QUEUE_POLL_MS = 4000; // calm: only while waiting to start
const REFETCH_ON = new Set(["working", "plan", "approval_requested", "approval_decided", "answer", "run_ended"]);

// `onAskAgain` is given only where the question text is still known (the Chat page); the API does
// not return the question, so a reloaded run has no "Ask again". The same holds for
// `onConfirmRestricted` (ask again with the local model reading restricted data). `question` and
// `onAsk` start the follow-up run for missing details.
export function RunView({
  runId,
  onAskAgain,
  onConfirmRestricted,
  question,
  onAsk,
}: {
  runId: string;
  onAskAgain?: () => void;
  onConfirmRestricted?: () => void;
  question?: string;
  onAsk?: (question: string) => void;
}) {
  const qc = useQueryClient();
  const admin = useSession().hasRole("admin");
  const [sent, setSent] = useState<string | null>(null); // approval id of the answer on its way
  const { events, ended, error } = useRunEvents(runId);
  const run = useQuery({
    queryKey: ["run", runId],
    queryFn: ({ signal }) =>
      api<RunViewData>(`/api/v1/runs/${encodeURIComponent(runId)}`, { signal }),
    // poll only while queued or waiting for a decision (it can expire without an event):
    // a started or ended run is driven by the event stream
    refetchInterval: (q) => {
      const d = q.state.data;
      const waits =
        d?.status === "queued" ||
        (!d?.ended_at && d?.approvals.some((a) => a.status === "pending"));
      return waits ? QUEUE_POLL_MS : false;
    },
  });
  const cancel = useMutation({
    mutationFn: () =>
      api<unknown>(`/api/v1/runs/${encodeURIComponent(runId)}/cancel`, { method: "POST" }),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["run", runId], exact: true }),
  });
  const decide = useMutation({
    mutationFn: (body: { approval_id: string; decision: "confirm" | "decline" }) =>
      api<unknown>(`/api/v1/runs/${encodeURIComponent(runId)}/confirm`, { method: "POST", body }),
    // the buttons stay off until the state was fetched again
    onSettled: async (_data, error) => {
      await qc.invalidateQueries({ queryKey: ["run", runId], exact: true });
      if (error) setSent(null);
    },
  });
  const alreadyStarted = cancel.error instanceof ApiError && cancel.error.code === "NOT_QUEUED";

  const triggers = events.filter((e) => REFETCH_ON.has(e.kind)).length + (ended ? 1 : 0);
  useEffect(() => {
    if (triggers > 0) void qc.invalidateQueries({ queryKey: ["run", runId], exact: true });
  }, [triggers, qc, runId]);

  const r = run.data;
  const cancelled = r?.error_code === "RUN_CANCELLED";
  const queued = r?.status === "queued";
  const confirmation = r?.confirmation ?? null;
  const forApprover =
    !confirmation &&
    !!r?.approvals.some((a) => a.status === "pending" && a.kind !== "user_confirm");
  const statusText = cancelled ? "cancelled" : confirmation ? "waiting for you" : r?.status;
  const outcome = r?.result?.outcome;
  const missing = outcome === "needs_detail" ? (r?.result?.missing ?? []) : [];
  const showCode = admin || !r?.result; // normal users get words, not codes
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
      <p role="status" className="sr-only">
        {confirmation ? "A transfer is waiting for your confirmation." : ""}
      </p>
      {decide.isError && (
        <Alert variant="destructive">
          <AlertDescription>
            Your answer could not be sent.{" "}
            {codeText(decide.error instanceof ApiError ? decide.error.code : null)} Check the state
            below before you try again.
          </AlertDescription>
        </Alert>
      )}
      {confirmation && (
        <ConfirmCard
          key={confirmation.approval_id}
          confirmation={confirmation}
          busy={sent === confirmation.approval_id}
          onDecide={(decision) => {
            setSent(confirmation.approval_id);
            decide.mutate({ approval_id: confirmation.approval_id, decision });
          }}
          onExpired={() => void run.refetch()}
        />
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
            <OutcomeLabel outcome={outcome} />
            {r?.cached && (
              <Badge variant="outline">Saved answer, {agoText(r.cached_at)}</Badge>
            )}
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          {outcome === "unknown" && <UnknownWarning />}
          <p role="status" className={forApprover ? "" : "sr-only"}>
            {forApprover ? "Waiting for an approver." : ""}
          </p>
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
              {r.error_code && !cancelled && !saidInTimeline && (errText || showCode) && (
                <p className="text-destructive">
                  {errText ? `${errText} ` : "Ended with "}
                  {showCode && (
                    <span className="font-mono text-xs">
                      {errText ? `(${r.error_code})` : r.error_code}
                    </span>
                  )}
                </p>
              )}
              {r.approvals.length > 0 && (
                <div>
                  <p className="font-medium">Approvals</p>
                  <ul className="flex flex-col gap-1">
                    {r.approvals.map((a) => (
                      <li key={a.approval_id} className="flex flex-wrap items-center gap-2">
                        <span className="font-mono">{a.tool}</span>
                        {a.kind === "user_confirm" && <span>your confirmation</span>}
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
      {missing.length > 0 &&
        (question && onAsk ? (
          <DetailsForm missing={missing} question={question} onAsk={onAsk} />
        ) : (
          <p className="text-sm">To add the missing details, ask your question again with them.</p>
        ))}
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
