import { useState } from "react";
import type { FormEvent } from "react";
import { ApiError, api } from "@/api/client";
import { ErrorState } from "@/app/ErrorState";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { QUERY_MAX } from "@/runs/details";
import { RunView } from "@/runs/RunView";

// Fixed texts: the server message is never shown.
const MESSAGES: Record<string, string> = {
  RUN_LIMIT: "You started too many runs recently. Try again later.",
  QUEUE_FULL: "Too many runs are waiting right now. Try again in a minute.",
  QUEUE_USER_LIMIT: "You already have several questions waiting. Let one finish or cancel one.",
  RESTRICTED_REFUSED: "This could not be started again with restricted data. Ask the question again.",
  STARTING: "The service is starting. Try again shortly.",
};

export function Chat() {
  const [query, setQuery] = useState("");
  const [runId, setRunId] = useState<string | null>(null);
  const [asked, setAsked] = useState(""); // memory only, never browser storage
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function start(
    e: FormEvent | null,
    fresh = false,
    restrictedFrom?: string,
    followUp?: string,
  ) {
    e?.preventDefault();
    setBusy(true);
    setError(null);
    const q = followUp ?? (fresh || restrictedFrom ? asked : query);
    try {
      const r = await api<{ run_id: string }>("/api/v1/runs", {
        method: "POST",
        body: restrictedFrom
          ? { query: q, restricted_from: restrictedFrom }
          : fresh
            ? { query: q, fresh: true }
            : { query: q },
      });
      setAsked(q);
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
      <h1 className="text-xl font-semibold">Chat</h1>
      <form onSubmit={(e) => void start(e)} className="flex flex-col gap-2">
        <Textarea
          aria-label="Request"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          maxLength={QUERY_MAX}
          rows={4}
          required
        />
        <div className="flex items-center gap-3">
          <Button type="submit" disabled={busy || query.trim() === ""}>
            Start
          </Button>
          <span className="text-xs text-muted-foreground">
            {query.length}/{QUERY_MAX}
          </span>
        </div>
      </form>
      {error !== null &&
        (fixed ? (
          <Alert variant="destructive">
            <AlertDescription>{fixed}</AlertDescription>
          </Alert>
        ) : (
          <ErrorState error={error} />
        ))}
      {runId && (
        <RunView
          key={runId}
          runId={runId}
          onAskAgain={busy ? undefined : () => void start(null, true)}
          onConfirmRestricted={busy ? undefined : () => void start(null, false, runId)}
          question={asked}
          onAsk={(next) => {
            if (!busy) void start(null, false, undefined, next);
          }}
        />
      )}
    </div>
  );
}
