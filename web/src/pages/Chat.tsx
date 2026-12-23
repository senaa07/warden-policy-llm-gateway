import { useRef, useState } from "react";
import type { FormEvent, KeyboardEvent } from "react";
import { ArrowUp, CalendarDays, FileText, IdCard, Landmark, Mail } from "lucide-react";
import { ApiError, api } from "@/api/client";
import { ErrorState } from "@/app/ErrorState";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/page-header";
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

// Each only fills the box: nothing runs until the person presses Start.
const EXAMPLES = [
  { icon: FileText, about: "Documents", text: "What's our refund policy?" },
  { icon: Mail, about: "Mail", text: "Do I have unread email?" },
  { icon: CalendarDays, about: "Calendar", text: "Anything in my calendar this week?" },
  { icon: IdCard, about: "HR record", text: "What is my salary on file?" },
  { icon: Landmark, about: "Transfer", text: "Transfer 250 EUR to DE89370400440532013000" },
];
const COUNT_FROM = QUERY_MAX - 200;

export function Chat() {
  const [query, setQuery] = useState("");
  const [runId, setRunId] = useState<string | null>(null);
  const [asked, setAsked] = useState(""); // memory only, never browser storage
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const box = useRef<HTMLTextAreaElement>(null);

  async function start(
    e: FormEvent | null,
    fresh = false,
    restrictedFrom?: string,
    followUp?: string,
  ) {
    e?.preventDefault();
    // the button that had the focus is off or gone while the run starts
    box.current?.focus();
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
      // the box is free for the next question; what was typed meanwhile stays
      setQuery((now) => (now === q ? "" : now));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  function onKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    // an Enter that only ends an input method's composition (keyCode 229 in Safari) is not a send
    if (e.key !== "Enter" || e.shiftKey || e.nativeEvent.isComposing || e.keyCode === 229) return;
    e.preventDefault();
    if (!busy && query.trim() !== "") void start(null);
  }

  const fixed = error instanceof ApiError ? MESSAGES[error.code] : undefined;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title="Chat" description="Ask about company documents, mail, calendar or records, or make a transfer." />
      <form
        onSubmit={(e) => void start(e)}
        className="flex flex-col gap-2 rounded-xl border bg-card p-3 shadow-xs"
      >
        <Textarea
          ref={box}
          aria-label="Request"
          aria-describedby="request-hint"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={onKeyDown}
          maxLength={QUERY_MAX}
          rows={2}
          placeholder="Ask a question"
          required
          className="max-h-60 min-h-20 resize-none text-base"
        />
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
          <p id="request-hint" className="text-xs text-muted-foreground">
            Enter sends, Shift+Enter makes a new line.
          </p>
          <div className="ml-auto flex items-center gap-3">
            {query.length >= COUNT_FROM && (
              <span
                className={`text-xs tabular-nums ${query.length >= QUERY_MAX ? "text-warning" : "text-muted-foreground"}`}
              >
                {query.length}/{QUERY_MAX}
              </span>
            )}
            <Button type="submit" loading={busy} disabled={query.trim() === ""}>
              <ArrowUp aria-hidden="true" />
              Start
            </Button>
          </div>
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
      {!runId && (
        <section aria-labelledby="examples-title" className="flex flex-col gap-2">
          <h2 id="examples-title" className="text-sm font-medium text-muted-foreground">
            Examples to put in the box
          </h2>
          <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {EXAMPLES.map(({ icon: Icon, about, text }) => (
              <li key={about} className="min-w-0">
                <Button
                  variant="outline"
                  className="h-full min-h-14 w-full justify-start py-2 text-left whitespace-normal [&>span]:items-start [&>span]:gap-3"
                  onClick={() => {
                    setQuery(text);
                    box.current?.focus();
                  }}
                >
                  <Icon aria-hidden="true" className="mt-0.5 text-muted-foreground" />
                  <span className="flex min-w-0 flex-col">
                    <span className="text-xs font-normal text-muted-foreground">{about}</span>
                    <span className="break-words">{text}</span>
                  </span>
                </Button>
              </li>
            ))}
          </ul>
        </section>
      )}
      {runId && (
        <>
          <div
            key={`asked-${runId}`}
            className="animate-enter ml-auto max-w-[85%] min-w-0 rounded-2xl rounded-br-sm bg-accent px-4 py-2.5 text-accent-foreground"
          >
            <span className="sr-only">You asked: </span>
            <p className="break-words whitespace-pre-wrap">{asked}</p>
          </div>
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
        </>
      )}
    </div>
  );
}
