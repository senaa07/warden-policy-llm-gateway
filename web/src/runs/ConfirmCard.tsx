import { useEffect, useRef, useState } from "react";
import type { Confirmation } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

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

  const rows: [string, string, string?][] = [
    ["Tool", c.tool, "font-mono"],
    ["Recipient IBAN", groupIban(c.args.recipient_iban), "font-mono"],
    ["Amount", `${c.args.amount} ${c.args.currency}`, "text-lg font-semibold"],
    ["Memo", c.args.memo || "none"],
  ];
  return (
    <Card
      ref={card}
      tabIndex={-1}
      role="group"
      aria-labelledby="confirm-title"
      className="border-primary outline-none focus-visible:ring-[3px] focus-visible:ring-ring"
    >
      <CardHeader>
        <CardTitle id="confirm-title">Confirm this transfer</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[auto_1fr]">
          {rows.map(([name, value, style]) => (
            <div key={name} className="contents">
              <dt className="text-muted-foreground">{name}</dt>
              <dd className={`mb-1 whitespace-pre-wrap break-words sm:mb-0 ${style ?? ""}`}>
                {value}
              </dd>
            </div>
          ))}
        </dl>
        {expired ? (
          <p role="alert">Time is up. This transfer was not sent from this card.</p>
        ) : (
          left !== null && (
            <p>
              Time left: {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}
            </p>
          )
        )}
        <div className="flex flex-wrap gap-2">
          <Button type="button" disabled={busy || expired} onClick={() => onDecide("confirm")}>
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
