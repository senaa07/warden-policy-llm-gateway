import { useState } from "react";
import type { FormEvent } from "react";
import type { MissingDetail } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { QUERY_MAX, inputFor, labelOf, nextQuestion } from "@/runs/details";

// The values go back as words of the user's own new question; there is no paused run.
export function DetailsForm({
  missing,
  question,
  onAsk,
}: {
  missing: MissingDetail[];
  question: string;
  onAsk: (question: string) => void;
}) {
  const [values, setValues] = useState<string[]>(() => missing.map(() => ""));
  const [problem, setProblem] = useState<string | null>(null);

  function submit(e: FormEvent) {
    e.preventDefault();
    if (missing.some((_, i) => !values[i]?.trim())) return setProblem("Fill in every field.");
    const next = nextQuestion(question, missing, values);
    if (next.length > QUERY_MAX) {
      return setProblem(
        `Your question with these values is longer than ${QUERY_MAX} characters. Ask it again, shorter.`,
      );
    }
    setProblem(null);
    onAsk(next);
  }

  // an amount and its currency sit next to each other
  const short = (arg: string) =>
    (arg === "amount" || arg === "currency") &&
    missing.some((m) => m.arg === "amount") &&
    missing.some((m) => m.arg === "currency");

  return (
    <Card className="animate-enter border-warning/60">
      <CardHeader>
        <CardTitle>More details needed</CardTitle>
        <CardDescription>Add them here and your question is asked again with them.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} aria-label="Missing details" className="flex flex-col gap-3">
          <div className="flex flex-wrap items-end gap-3">
            {missing.map((m, i) => (
              <div
                key={`${m.tool}.${m.arg}`}
                className={`flex flex-col gap-1 ${short(m.arg) ? "min-w-28 flex-1" : "w-full"}`}
              >
                <Label htmlFor={`detail-${i}`}>{m.question || labelOf(m)}</Label>
                <Input
                  id={`detail-${i}`}
                  {...inputFor(m.arg)}
                  required
                  maxLength={QUERY_MAX}
                  value={values[i] ?? ""}
                  onChange={(e) =>
                    setValues((v) => v.map((old, j) => (j === i ? e.target.value : old)))
                  }
                />
              </div>
            ))}
          </div>
          {problem && (
            <p role="alert" className="text-sm text-destructive">
              {problem}
            </p>
          )}
          <Button type="submit" className="self-start">
            Send details
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
