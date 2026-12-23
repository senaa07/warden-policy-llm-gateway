import { useEffect, useState } from "react";
import { Ban, CircleCheck, CircleDashed, CircleMinus, CircleX, Clock, LoaderCircle } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { stepName, stepWord } from "@/runs/progress";
import type { Step, StepState } from "@/runs/progress";

const LOOKS: Record<StepState, [LucideIcon, string]> = {
  planned: [CircleDashed, "text-muted-foreground"],
  checking: [LoaderCircle, "text-info"],
  running: [LoaderCircle, "text-info"],
  waiting: [Clock, "text-warning"],
  done: [CircleCheck, "text-success"],
  denied: [Ban, "text-destructive"],
  failed: [CircleX, "text-destructive"],
  skipped: [CircleMinus, "text-muted-foreground"],
};

// The time a step has taken so far. Its own timer, so only this text renders each second.
function Elapsed({ since }: { since: string }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);
  const start = Date.parse(since);
  if (Number.isNaN(start)) return null;
  const s = Math.max(0, Math.floor((now - start) / 1000));
  return (
    <span className="ml-auto pl-2 text-xs text-muted-foreground tabular-nums" title={since}>
      {s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`}
    </span>
  );
}

export function ProgressList({ steps, live, ownConfirmation }: {
  steps: Step[];
  live: boolean; // the run has not ended: the current step shows its time
  ownConfirmation: boolean;
}) {
  return (
    <ol aria-label="Progress" className="flex flex-col">
      {steps.map((s, i) => {
        const reading = s.reading;
        const [Icon, tone] = LOOKS[reading ? "running" : s.state];
        const active = reading || s.state === "checking" || s.state === "running" || s.state === "waiting";
        const approved = s.approved && s.state !== "denied";
        return (
          <li
            key={s.kind === "tool" ? `tool-${i}` : s.kind}
            aria-current={live && active ? "step" : undefined}
            className="animate-item relative flex min-h-8 items-start gap-3 py-1.5"
          >
            {i < steps.length - 1 && (
              <span aria-hidden="true" className="absolute top-7 -bottom-1 left-2 w-px bg-border" />
            )}
            <Icon
              aria-hidden="true"
              className={`mt-0.5 size-4 shrink-0 ${tone} ${
                Icon === LoaderCircle ? "animate-spin" : ""
              }`}
            />
            <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
              <span
                className={`break-all ${s.kind === "tool" ? "font-mono text-[0.8125rem]" : ""} ${
                  s.state === "planned" || s.state === "skipped" ? "text-muted-foreground" : "font-medium"
                }`}
              >
                {stepName(s)}
              </span>
              <span className={`text-xs break-all ${tone}`}>{stepWord(s, ownConfirmation)}</span>
              {approved && <span className="text-xs font-medium text-success">approved</span>}
            </span>
            {live && active && s.since && <Elapsed key={s.since} since={s.since} />}
          </li>
        );
      })}
    </ol>
  );
}
