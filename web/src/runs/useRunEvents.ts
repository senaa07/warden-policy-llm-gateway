import { useEffect, useState } from "react";
import { ApiError, api } from "@/api/client";
import { EVENT_KINDS, mergeEvents, parseEvent } from "@/runs/events";
import type { RunEvent } from "@/runs/events";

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
    es.addEventListener("open", () => setError(null));
    es.addEventListener("error", () => {
      if (done || es.readyState !== EventSource.CLOSED) return; // CONNECTING: it retries itself
      // The stream was refused or ended for good: a 401 means the session is gone (the client
      // runs onUnauthorized); anything else is shown.
      void api("/api/v1/session").then(
        () => setError("The live stream was closed."),
        (e: unknown) => {
          if (!(e instanceof ApiError && e.status === 401)) setError("The live stream was closed.");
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
