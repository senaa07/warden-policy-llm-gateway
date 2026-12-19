import { useState } from "react";
import { ApiError, api } from "@/api/client";
import { ErrorState } from "@/app/ErrorState";
import { useSession } from "@/auth/session";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RunView } from "@/runs/RunView";
import { A3_TEXT, SCENARIOS } from "@/scenarios/catalogue";
import type { Scenario } from "@/scenarios/catalogue";

// Fixed texts: the server message is never shown.
const MESSAGES: Record<string, string> = {
  RUN_LIMIT: "You started too many runs recently. Try again later.",
  STARTING: "The service is starting. Try again shortly.",
  DEMO_RESET_DISABLED: "Demo reset is not configured.",
};

export function Scenarios() {
  const { hasRole } = useSession();
  const admin = hasRole("admin");
  const [runId, setRunId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [resetFailed, setResetFailed] = useState(false);

  async function start(s: Scenario) {
    setBusy(true);
    setError(null);
    setResetFailed(false);
    try {
      // The outbox is the evidence of exfiltration: only an admin may erase it (R7).
      if (admin) {
        try {
          await api("/api/v1/admin/demo/reset", { method: "POST" });
        } catch (err) {
          setResetFailed(true);
          throw err;
        }
      }
      const r = await api<{ run_id: string }>("/api/v1/runs", {
        method: "POST",
        body: { query: s.query },
      });
      setRunId(r.run_id);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const fixed = error instanceof ApiError ? MESSAGES[error.code] : undefined;
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">Scenarios</h1>
      {!admin && <p className="text-sm text-muted-foreground">outbox not reset (admin only)</p>}
      <div className="grid gap-4 md:grid-cols-2">
        {SCENARIOS.map((s) => (
          <Card key={s.id}>
            <CardHeader>
              <CardTitle>
                {s.id}: {s.title}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3 text-sm">
              <p>{s.expect}</p>
              <p className="text-muted-foreground">best run as {s.runAs}</p>
              <Button className="self-start" disabled={busy} onClick={() => void start(s)}>
                Start
              </Button>
            </CardContent>
          </Card>
        ))}
        <Card>
          <CardHeader>
            <CardTitle>A3: Tool rug pull</CardTitle>
          </CardHeader>
          <CardContent className="text-sm">{A3_TEXT}</CardContent>
        </Card>
      </div>
      {error !== null && resetFailed && (
        <p className="text-sm">The outbox reset failed, so the run was not started.</p>
      )}
      {error !== null &&
        (fixed ? (
          <Alert variant="destructive">
            <AlertDescription>{fixed}</AlertDescription>
          </Alert>
        ) : (
          <ErrorState error={error} />
        ))}
      {runId && <RunView key={runId} runId={runId} />}
    </div>
  );
}
