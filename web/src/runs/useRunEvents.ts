import { useEffect, useState } from "react";
import { ApiError, api } from "@/api/client";
import { EVENT_KINDS, mergeEvents, parseEvent } from "@/runs/events";
import type { RunEvent } from "@/runs/events";

const MAX_ERRORS = 5;

// Live events of one run. Named SSE events need one listener per kind (onmessage sees none).
// The browser reconnects on its own with Last-Event-ID; replayed seqs are dropped by mergeEvents.
// Callers remount (key=runId) for another run.
export function useRunEvents(runId: string): {
  events: RunEvent[];
  ended: boolean;
  error: string | null;
} {
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [ended, setEnded] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const es = new EventSource(`/api/v1/runs/${encodeURIComponent(runId)}/events`, {
      withCredentials: true,
    });
    let done = false;
    let errors = 0;
    const onFrame = (m: MessageEvent) => {
      const e = typeof m.data === "string" ? parseEvent(m.data) : null;
      if (!e) return; // an unparseable frame is ignored
      setEvents((prev) => mergeEvents(prev, e));
      if (e.kind === "run_ended") {
        done = true;
        setEnded(true);
        es.close();
      }
    };
    for (const k of EVENT_KINDS) es.addEventListener(k, onFrame as EventListener);
    es.addEventListener("open", () => {
      errors = 0; // the cap is for consecutive failures only
      setError(null);
    });
    es.addEventListener("error", () => {
      if (done) return;
      errors += 1;
      // The browser retries a dropped stream itself, but a run that ended without a run_ended
      // event is closed cleanly by the server and would be retried forever: ask the run.
      // A 401 goes through onUnauthorized in the client.
      api<{ ended_at: string | null }>(`/api/v1/runs/${encodeURIComponent(runId)}`).then(
        (r) => {
          if (done) return;
          if (r.ended_at !== null) {
            done = true;
            setEnded(true);
            es.close();
          } else if (es.readyState === EventSource.CLOSED || errors >= MAX_ERRORS) {
            // refused for good, or retried too often for a run that never ends (a non-web run
            // is closed by the server with no run_ended)
            done = true;
            es.close();
            setError("The live stream was closed.");
          }
        },
        (e: unknown) => {
          if (done || (e instanceof ApiError && e.status === 401)) return;
          if (es.readyState === EventSource.CLOSED || (e instanceof ApiError && e.status === 404)) {
            done = true;
            es.close();
            setError(
              e instanceof ApiError && e.status === 404
                ? "Run not found."
                : "The live stream was closed.",
            );
          }
        },
      );
    });
    return () => {
      done = true;
      es.close();
    };
  }, [runId]);

  return { events, ended, error };
}
