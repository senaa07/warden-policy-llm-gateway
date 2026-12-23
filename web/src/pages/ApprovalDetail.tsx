import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Check, X } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { ApiError, api } from "@/api/client";
import type { ApprovalView } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { useSession } from "@/auth/session";
import { ProvenanceTree } from "@/approvals/ProvenanceTree";
import { reasonLines } from "@/approvals/reasons";
import { TimeLeft } from "@/approvals/TimeLeft";
import { onlyRecipient, WhatWouldRun } from "@/approvals/WhatWouldRun";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { Textarea } from "@/components/ui/textarea";
import { Time } from "@/components/ui/time";

const COMMENT_MAX = 500; // approvals_routes.py COMMENT_MAX
const COUNT_FROM = COMMENT_MAX - 100;

// Fixed texts: the server message is never shown. Other codes (FOUR_EYES_REQUIRED, ...) show
// as their code through ErrorState.
const FIXED: Record<string, string> = {
  ALREADY_DECIDED: "This approval was already decided.",
  APPROVAL_TIMEOUT: "This approval timed out.",
  FOUR_EYES_REQUIRED: "You requested this, and this action needs a second person to decide.",
};

const RESULTS: Record<string, { title: string; variant: "success" | "destructive" | "default" }> = {
  approved: { title: "The step was approved and can run.", variant: "success" },
  rejected: { title: "The step was rejected, so it does not run.", variant: "destructive" },
  expired: { title: "Nobody decided in time, so the step does not run.", variant: "default" },
};

function Back() {
  return (
    <Link
      to="/approvals"
      className="inline-flex min-h-10 w-fit items-center gap-1.5 text-sm font-medium text-primary underline-offset-4 hover:underline"
    >
      <ArrowLeft aria-hidden="true" className="size-4" />
      Back to approvals
    </Link>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="mt-0.5 font-medium break-words">{children}</dd>
    </div>
  );
}

export function ApprovalDetail() {
  const { approvalId = "" } = useParams();
  const { session, hasRole } = useSession();
  const qc = useQueryClient();
  const [comment, setComment] = useState("");
  const path = `/api/v1/approvals/${encodeURIComponent(approvalId)}`;
  const q = useQuery({
    queryKey: ["approval", approvalId],
    queryFn: ({ signal }) => api<ApprovalView>(path, { signal }),
  });
  const decide = useMutation({
    mutationFn: (decision: "approve" | "reject") =>
      api<unknown>(`${path}/decide`, { method: "POST", body: { decision, comment } }),
    // returned, so the buttons stay off until the new state is here
    onSettled: () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: ["approval", approvalId] }),
        qc.invalidateQueries({ queryKey: ["approvals"] }),
      ]),
  });

  if (q.isError || q.isPending) {
    return (
      <div className="flex flex-col gap-4">
        <Back />
        <PageHeader title="Approval" />
        {q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : (
          <Card>
            <CardContent>
              <Skeleton lines={5} />
            </CardContent>
          </Card>
        )}
      </div>
    );
  }
  const a = q.data;
  if (a.kind === "user_confirm") {
    return (
      <div className="flex flex-col gap-4">
        <Back />
        <p className="text-sm">This is not an approval request.</p>
      </div>
    );
  }
  const own = session !== null && a.run_user === session.principal_id;
  const canSeeRun = own || hasRole("admin"); // the api decides; this only avoids a dead link
  const fixed = decide.error instanceof ApiError ? FIXED[decide.error.code] : undefined;
  const pending = a.status === "pending";
  const result = RESULTS[a.status];
  return (
    <div className="flex max-w-3xl flex-col gap-4">
      <Back />
      <PageHeader
        title={
          <>
            Approval <span className="font-mono text-lg break-all">{a.tool}</span>
            <StatusBadge status={a.status} />
          </>
        }
      />
      <Card>
        <CardContent className="flex flex-col gap-3 text-sm">
          <dl className="grid gap-3 sm:grid-cols-2">
            <Fact label="For">{a.run_user}</Fact>
            <Fact label="Requested from">{a.requested_from}</Fact>
            <Fact label={pending ? "Decide before" : "Expiry"}>
              <span className="flex flex-wrap items-center gap-2">
                <Time iso={a.expires_at} mode="local" />
                {pending && <TimeLeft expires={a.expires_at} />}
              </span>
            </Fact>
          </dl>
          {canSeeRun && (
            <Link className="w-fit text-primary underline underline-offset-4" to={`/runs/${encodeURIComponent(a.run_id)}`}>
              Open the run
            </Link>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Why it needs a decision</CardTitle>
        </CardHeader>
        <CardContent>
          <ul className="flex flex-col gap-2 text-sm">
            {reasonLines(a.tool, a.reasons, onlyRecipient(a.shown_provenance)).map((line) => (
              <li key={line} className="break-words">
                {line}
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>What would run</CardTitle>
        </CardHeader>
        <CardContent>
          <WhatWouldRun provenance={a.shown_provenance} />
        </CardContent>
      </Card>
      <details className="rounded-lg border bg-card px-4 text-sm">
        <summary className="flex min-h-10 cursor-pointer items-center font-medium">Technical details</summary>
        <div className="flex flex-col gap-3 pb-4">
          <ul aria-label="Reason codes" className="flex flex-col gap-1 font-mono text-xs break-all text-muted-foreground">
            {a.reasons.map((r, i) => (
              <li key={`${i}-${r}`}>{r}</li>
            ))}
          </ul>
          <ProvenanceTree provenance={a.shown_provenance} />
        </div>
      </details>
      {decide.isError &&
        (fixed ? (
          <Alert variant="destructive">
            <AlertDescription>{fixed}</AlertDescription>
          </Alert>
        ) : (
          <ErrorState error={decide.error} />
        ))}
      {pending && !decide.isSuccess && (
        <Card>
          <CardHeader>
            <CardTitle>Decision</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {own && (
              <Alert>
                <AlertDescription>You requested this. Some actions need a second person; if this is one, you will be told when you decide.</AlertDescription>
              </Alert>
            )}
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="comment">Comment</Label>
              <Textarea
                id="comment"
                value={comment}
                maxLength={COMMENT_MAX}
                onChange={(e) => setComment(e.target.value)}
                rows={3}
              />
              {comment.length >= COUNT_FROM && (
                <p className="text-right text-xs tabular-nums text-muted-foreground">
                  {comment.length} / {COMMENT_MAX} characters
                </p>
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                loading={decide.isPending && decide.variables === "approve"}
                disabled={decide.isPending}
                onClick={() => decide.mutate("approve")}
              >
                <Check aria-hidden="true" />
                Approve
              </Button>
              <Button
                variant="destructive"
                loading={decide.isPending && decide.variables === "reject"}
                disabled={decide.isPending}
                onClick={() => decide.mutate("reject")}
              >
                <X aria-hidden="true" />
                Reject
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
      {!pending && (
        <Alert
          variant={result?.variant ?? "default"}
          // a rejection is a result, not a problem: no alert role
          role="status"
          className="animate-enter"
        >
          <AlertTitle>{result?.title ?? "This request is closed."}</AlertTitle>
          <AlertDescription>
            {a.decided_by && (
              <p>
                Decided by {a.decided_by} <Time iso={a.decided_at} mode="local" />
              </p>
            )}
            {a.comment && <p className="whitespace-pre-wrap">Comment: {a.comment}</p>}
            <Back />
          </AlertDescription>
        </Alert>
      )}
    </div>
  );
}
