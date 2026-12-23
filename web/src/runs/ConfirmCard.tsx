import { useEffect, useRef, useState } from "react";
import { Clock } from "lucide-react";
import type { Confirmation } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const groupIban = (iban: string) => iban.replace(/\s+/g, "").replace(/(.{4})(?=.)/g, "$1 ");

function secondsLeft(iso: string): number | null {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : Math.max(0, Math.ceil((t - Date.now()) / 1000));
}

// A waiting transfer. Not a form and no autofocus on a button: only a click (or Enter on the
// focused button) confirms. Focus goes to the card. `busy` is true from the first click on.
export function ConfirmCard({
  confirmation: c,
  busy,
  onDecide,
  onExpired,
}: {
  confirmation: Confirmation;
  busy: boolean;
  onDecide: (decision: "confirm" | "decline") => void;
  onExpired: () => void;
}) {
  const card = useRef<HTMLDivElement>(null);
  const [left, setLeft] = useState(() => secondsLeft(c.expires_at));
  const expired = left === 0;

  useEffect(() => card.current?.focus(), []);
  useEffect(() => {
    const id = setInterval(() => setLeft(secondsLeft(c.expires_at)), 1000);
    return () => clearInterval(id);
  }, [c.expires_at]);
  useEffect(() => {
    if (expired) onExpired();
  }, [expired]); // eslint-disable-line react-hooks/exhaustive-deps -- once, when the time runs out

  const soon = left !== null && left <= 120;
  const rows: [string, string, string?][] = [
    ["Tool", c.tool, "font-mono"],
    ["Recipient IBAN", groupIban(c.args.recipient_iban), "font-mono text-base"],
    ["Amount", `${c.args.amount} ${c.args.currency}`, "text-2xl font-semibold tabular-nums"],
    ["Memo", c.args.memo || "none"],
  ];
  return (
    <Card
      ref={card}
      tabIndex={-1}
      role="group"
      aria-labelledby="confirm-title"
      className="animate-enter border-2 border-primary outline-none focus-visible:ring-[3px] focus-visible:ring-ring"
    >
      <CardHeader>
        <CardTitle id="confirm-title">Confirm this transfer</CardTitle>
        <CardDescription>Nothing is sent until you confirm. Check the recipient and the amount.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 text-sm">
        <dl className="grid items-baseline gap-x-6 gap-y-2 sm:grid-cols-[auto_1fr]">
          {rows.map(([name, value, style]) => (
            <div key={name} className="contents">
              <dt className="text-muted-foreground">{name}</dt>
              <dd className={`mb-1 break-words whitespace-pre-wrap sm:mb-0 ${style ?? ""}`}>
                {value}
              </dd>
            </div>
          ))}
        </dl>
        {expired ? (
          <p role="alert" className="font-medium text-destructive">
            Time is up. This transfer was not sent from this card.
          </p>
        ) : (
          left !== null && (
            <p className={`flex items-center gap-2 tabular-nums ${soon ? "font-medium text-warning" : "text-muted-foreground"}`}>
              <Clock aria-hidden="true" className="size-4" />
              Time left: {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}
              {soon && " (ending soon)"}
            </p>
          )
        )}
        <div className="flex flex-wrap gap-3">
          <Button type="button" loading={busy} disabled={expired} onClick={() => onDecide("confirm")}>
            Confirm transfer
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={busy || expired}
            onClick={() => onDecide("decline")}
          >
            Cancel
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
