import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { ApiError, api } from "@/api/client";
import type { ApprovalView } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { useSession } from "@/auth/session";
import { ProvenanceTree } from "@/approvals/ProvenanceTree";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

const COMMENT_MAX = 500; // approvals_routes.py COMMENT_MAX

// Fixed texts: the server message is never shown. Other codes (FOUR_EYES_REQUIRED, ...) show
// as their code through ErrorState.
const FIXED: Record<string, string> = {
  ALREADY_DECIDED: "This approval was already decided.",
  APPROVAL_TIMEOUT: "This approval timed out.",
  FOUR_EYES_REQUIRED: "You requested this, and this action needs a second person to decide.",
};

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
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["approval", approvalId] });
      void qc.invalidateQueries({ queryKey: ["approvals"] });
    },
  });

  if (q.isError) return <ErrorState error={q.error} />;
  if (q.isPending) return <p className="text-sm text-muted-foreground">Loading...</p>;
  const a = q.data;
  if (a.kind === "user_confirm") {
    return <p className="text-sm">This is not an approval request.</p>;
  }
  const own = session !== null && a.run_user === session.principal_id;
  const canSeeRun = own || hasRole("admin"); // the api decides; this only avoids a dead link
  const fixed = decide.error instanceof ApiError ? FIXED[decide.error.code] : undefined;
  return (
    <div className="flex flex-col gap-4">
      <h1 className="flex flex-wrap items-center gap-2 text-xl font-semibold">
        Approval <span className="font-mono text-base">{a.tool}</span>
        <Badge variant="secondary">{a.status}</Badge>
      </h1>
      <Card>
        <CardHeader>
          <CardTitle>Request</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-sm">
          <p>Run user: {a.run_user}</p>
          <p>Requested from: {a.requested_from}</p>
          <p>Expires: {a.expires_at}</p>
          {canSeeRun && (
            <Link className="underline" to={`/runs/${encodeURIComponent(a.run_id)}`}>
              Open the run
            </Link>
          )}
          <div>
            <p className="font-medium">Reasons</p>
            <ul className="list-disc pl-5">
              {a.reasons.map((r, i) => (
                <li key={`${i}-${r}`}>{r}</li>
              ))}
            </ul>
          </div>
          {a.decided_by && (
            <p>
              Decided by {a.decided_by} at {a.decided_at}
              {a.comment ? `: ${a.comment}` : ""}
            </p>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>What would run</CardTitle>
        </CardHeader>
        <CardContent>
          <ProvenanceTree provenance={a.shown_provenance} />
        </CardContent>
      </Card>
      {decide.isError &&
        (fixed ? (
          <Alert variant="destructive">
            <AlertDescription>{fixed}</AlertDescription>
          </Alert>
        ) : (
          <ErrorState error={decide.error} />
        ))}
      {a.status === "pending" && (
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
            <Label htmlFor="comment">Comment</Label>
            <Textarea
              id="comment"
              value={comment}
              maxLength={COMMENT_MAX}
              onChange={(e) => setComment(e.target.value)}
              rows={3}
            />
            <div className="flex gap-2">
              <Button disabled={decide.isPending} onClick={() => decide.mutate("approve")}>
                Approve
              </Button>
              <Button
                variant="destructive"
                disabled={decide.isPending}
                onClick={() => decide.mutate("reject")}
              >
                Reject
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
