import { useState } from "react";
import { ArrowDown, Play, Terminal } from "lucide-react";
import { ApiError, api } from "@/api/client";
import { ErrorState } from "@/app/ErrorState";
import { useSession } from "@/auth/session";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { cn } from "@/lib/utils";
import { RunView } from "@/runs/RunView";
import { A3_TEXT, SCENARIOS } from "@/scenarios/catalogue";
import type { Scenario } from "@/scenarios/catalogue";

// Fixed texts: the server message is never shown.
const MESSAGES: Record<string, string> = {
  RUN_LIMIT: "You started too many runs recently. Try again later.",
  STARTING: "The service is starting. Try again shortly.",
  DEMO_RESET_DISABLED: "Demo reset is not configured.",
};

// Ref of what a click produced (the run, or why there is none): called once, when it appears.
function reveal(el: HTMLElement | null) {
  const still = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  el?.scrollIntoView?.({ behavior: still ? "auto" : "smooth", block: "start" });
}

export function Scenarios() {
  const { hasRole } = useSession();
  const admin = hasRole("admin");
  const [run, setRun] = useState<{ id: string; scenario: string } | null>(null);
  const [busy, setBusy] = useState<string | null>(null); // id of the pressed scenario
  const [error, setError] = useState<unknown>(null);
  const [resetFailed, setResetFailed] = useState(false);

  async function start(s: Scenario) {
    setBusy(s.id);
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
      setRun({ id: r.run_id, scenario: s.id });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(null);
    }
  }

  const fixed = error instanceof ApiError ? MESSAGES[error.code] : undefined;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title="Scenarios" description="Prepared questions that show what Warden allows and stops." />
      {!admin && <p className="text-sm text-muted-foreground">outbox not reset (admin only)</p>}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {SCENARIOS.map((s) => (
          <Card key={s.id} className={cn(run?.scenario === s.id && "border-primary ring-1 ring-primary")}>
            <CardHeader>
              <CardTitle>
                {s.id}: {s.title}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-1 flex-col gap-3 text-sm">
              <p>{s.expect}</p>
              <p className="text-muted-foreground">best run as {s.runAs}</p>
              <div className="mt-auto flex flex-wrap items-center gap-2">
                <Button
                  variant="outline"
                  loading={busy === s.id}
                  disabled={busy !== null}
                  onClick={() => void start(s)}
                >
                  <Play aria-hidden="true" />
                  Start
                </Button>
                {run?.scenario === s.id && (
                  <Badge>
                    <ArrowDown aria-hidden="true" />
                    run shown below
                  </Badge>
                )}
              </div>
            </CardContent>
          </Card>
        ))}
        <Card className="border-dashed">
          <CardHeader>
            <CardTitle>A3: Tool rug pull</CardTitle>
          </CardHeader>
          <CardContent className="flex items-start gap-2 text-sm text-muted-foreground">
            <Terminal aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
            <p>{A3_TEXT}</p>
          </CardContent>
        </Card>
      </div>
      {error !== null && (
        <div ref={reveal} className="flex scroll-mt-28 flex-col gap-2">
          {resetFailed && <p className="text-sm">The outbox reset failed, so the run was not started.</p>}
          {fixed ? (
            <Alert variant="destructive">
              <AlertDescription>{fixed}</AlertDescription>
            </Alert>
          ) : (
            <ErrorState error={error} />
          )}
        </div>
      )}
      {run && (
        // tall enough that its top can be scrolled to while the run is still loading
        <section key={run.id} ref={reveal} aria-label="Started run" className="min-h-[70vh] scroll-mt-28">
          <h2 className="mb-3 text-lg font-semibold">Run started from {run.scenario}</h2>
          <RunView runId={run.id} />
        </section>
      )}
    </div>
  );
}
