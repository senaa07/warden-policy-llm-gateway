import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, ChevronRight, RotateCw } from "lucide-react";
import { ApiError, api } from "@/api/client";
import type { RunView as RunViewData } from "@/api/types";
import { useSession } from "@/auth/session";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { ErrorState } from "@/app/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { Time } from "@/components/ui/time";
import { Answer } from "@/runs/Answer";
import { ConfirmCard } from "@/runs/ConfirmCard";
import { DetailsForm } from "@/runs/DetailsForm";
import { OutcomeLabel, UnknownWarning } from "@/runs/Outcome";
import { workingText } from "@/runs/events";
import { agoText, codeText, queueText } from "@/runs/format";
import { ProgressList } from "@/runs/ProgressList";
import { progressSteps } from "@/runs/progress";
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
  const statusText = cancelled
    ? "cancelled"
    : confirmation
      ? "waiting for you"
      : r?.status === "waiting_approval"
        ? "waiting for approval"
        : r?.status;
  const outcome = r?.result?.outcome;
  const missing = outcome === "needs_detail" ? (r?.result?.missing ?? []) : [];
  const showCode = admin || !r?.result; // normal users get words, not codes
  const errText = codeText(r?.error_code);
  // the timeline may already show the firewall's own message for this code: say it once
  const saidInTimeline = errText !== undefined && events.some((e) => e.message === errText);
  const over = ended || ["completed", "failed", "halted"].includes(r?.status ?? "");
  const wentWrong =
    r?.status === "failed" || r?.status === "halted" || events.some((e) => e.decision === "blocked");
  const hasAnswer = (r?.answer_parts.length ?? 0) > 0;
  const steps =
    r && !r.cached && !cancelled
      ? progressSteps({ events, planTools: r.plan_tools, status: r.status, ended, answered: hasAnswer })
      : [];
  const showSteps = steps.some((s) => s.state !== "skipped");
  const writing = steps.some((s) => s.kind === "answer" && s.state === "running" && !s.reading);
  // one line that always says what is happening; screen readers hear it change
  let headline = "";
  if (confirmation) headline = "Check the transfer below, then confirm or cancel it.";
  else if (forApprover) headline = "Waiting for an approver.";
  else if (queued) headline = queueText();
  else if (over) {
    if (r?.status === "completed")
      headline = missing.length > 0 ? "More details are needed." : "Finished.";
    else if (r && !cancelled) headline = "Stopped before the end.";
  } else if (r?.status === "running") {
    headline = writing ? "Writing the answer" : (workingText(events) ?? "Working");
  }
  // codes a person chose or that need no alarm
  const calm = cancelled || r?.error_code === "CONFIRM_DECLINED";
  return (
    <div className="flex flex-col gap-4">
      {error && (
        <Alert variant="destructive">
          <AlertDescription>
            <p>{error}</p>
            {r && (
              <>
                <p>What you see may be out of date.</p>
                <Button variant="outline" size="sm" loading={run.isFetching} onClick={() => void run.refetch()}>
                  <RotateCw aria-hidden="true" />
                  Reload state
                </Button>
              </>
            )}
          </AlertDescription>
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
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            Status
            {r && statusText && (
              <span role="status">
                <StatusBadge status={statusText} />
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
          {run.isError && <ErrorState error={run.error} onRetry={() => void run.refetch()} />}
          {!r && !run.isError && <Skeleton lines={3} />}
          {/* the bar has its place from the start, so nothing moves when it stops */}
          <div className="relative pb-3">
            <p role="status" className={headline ? "text-base font-medium" : "sr-only"}>
              {headline}
            </p>
            {!over && (queued || r?.status === "running") && (
              <div aria-hidden="true" className="absolute inset-x-0 bottom-0">
                <div className="progress-shimmer" />
              </div>
            )}
          </div>
          {showSteps && <ProgressList steps={steps} live={!over} ownConfirmation={!!confirmation} />}
          {forApprover && (
            <p className="text-muted-foreground">
              An approver has to decide before this goes on. You can leave this page and find the run
              under Runs later.
              {r?.approvals.map(
                (a) =>
                  a.status === "pending" &&
                  a.expires_at && (
                    <span key={a.approval_id}>
                      {" "}
                      The request expires <Time iso={a.expires_at} />.
                    </span>
                  ),
              )}
            </p>
          )}
          {queued && r && (
            <div className="flex flex-col gap-2">
              <p className="text-muted-foreground">
                It starts by itself when a worker is free. You can cancel it until then.
              </p>
              <Button
                variant="outline"
                size="sm"
                className="self-start"
                loading={cancel.isPending}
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
          {r?.cached && (
            <div className="flex flex-col gap-2">
              <p>Answered from a saved answer, so no new plan was needed.</p>
              {onAskAgain && (
                <Button variant="outline" size="sm" className="self-start" onClick={onAskAgain}>
                  Ask again
                </Button>
              )}
            </div>
          )}
          {r?.can_confirm_restricted && onConfirmRestricted && (
            <Alert variant="warning">
              <AlertDescription>
                <p>
                  This answer needs restricted data. Only the local model on this machine will read
                  it, and the read is recorded.
                </p>
                <Button
                  variant="outline"
                  size="sm"
                  className="mt-1 h-auto min-h-9 py-1.5 whitespace-normal"
                  onClick={onConfirmRestricted}
                >
                  Read restricted data with the local model
                </Button>
              </AlertDescription>
            </Alert>
          )}
          {r?.error_code && cancelled && <p>{errText}</p>}
          {/* a worded answer already says why: once is enough (an admin keeps the code) */}
          {r?.error_code && !cancelled && !saidInTimeline && (showCode || (errText && !hasAnswer)) && (
            <p className={calm ? "" : "rounded-lg bg-destructive-soft px-3 py-2 text-destructive-soft-foreground"}>
              {errText ? `${errText} ` : "Ended with "}
              {showCode && (
                <span className="font-mono text-xs break-all">
                  {errText ? `(${r.error_code})` : r.error_code}
                </span>
              )}
            </p>
          )}
          {r && r.approvals.length > 0 && (
            <div>
              <p className="font-medium">Approvals</p>
              <ul className="mt-1 flex flex-col gap-1">
                {r.approvals.map((a) => (
                  <li key={a.approval_id} className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs break-all">{a.tool}</span>
                    {a.kind === "user_confirm" && <span>your confirmation</span>}
                    <StatusBadge status={a.status} />
                    {a.comment && (
                      <span className="break-words whitespace-pre-wrap">Approver: {a.comment}</span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </CardContent>
      </Card>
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
      {r && hasAnswer && (
        <Card className="animate-enter border-primary/40 shadow-md">
          <CardHeader>
            <CardTitle className="text-lg">Answer</CardTitle>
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
      {(r || events.length > 0) && (
        <details open={!over || wentWrong} className="group rounded-xl border bg-card">
          <summary className="flex min-h-11 cursor-pointer list-none items-center gap-2 rounded-xl px-4 font-semibold sm:px-5 [&::-webkit-details-marker]:hidden">
            <ChevronRight aria-hidden="true" className="size-4 transition-transform group-open:rotate-90" />
            Details
            <span className="text-xs font-normal text-muted-foreground">plan and timeline</span>
          </summary>
          <div className="flex flex-col gap-4 border-t px-4 py-4 text-sm sm:px-5">
            {r && !queued && !r.cached && !cancelled && (
              <>
                <p>
                  Planner model:{" "}
                  <span className="font-mono break-all">{r.planner_model ?? "not planned yet"}</span>
                </p>
                <div>
                  <p className="font-medium">Plan</p>
                  {r.plan_tools.length === 0 ? (
                    <p className="text-muted-foreground">No plan yet.</p>
                  ) : (
                    <ol className="list-decimal pl-5">
                      {r.plan_tools.map((t, i) => (
                        <li key={`${i}-${t}`} className="font-mono break-all">
                          {t}
                        </li>
                      ))}
                    </ol>
                  )}
                </div>
              </>
            )}
            <div className="flex flex-col gap-2">
              <h2 className="font-medium">Timeline</h2>
              <RunTimeline events={events} />
            </div>
          </div>
        </details>
      )}
    </div>
  );
}

// The /runs/:runId route; the key makes another run a fresh stream. Only here has the run its own
// page heading: embedded in Chat and Scenarios the page already has one.
export function RunRoute() {
  const { runId } = useParams();
  if (!runId) return null;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Run"
        description={<span className="font-mono break-all">{runId}</span>}
        actions={
          <Button asChild variant="outline" size="sm">
            <Link to="/runs">
              <ArrowLeft aria-hidden="true" />
              All runs
            </Link>
          </Button>
        }
      />
      <RunView key={runId} runId={runId} />
    </div>
  );
}
