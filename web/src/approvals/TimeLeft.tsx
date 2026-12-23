import { useEffect, useState } from "react";
import { Clock } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { timeLeft } from "./time";

const TICK_MS = 15_000;

// The time left of a pending approval. "expires in" plus a warning badge when it runs out soon.
export function TimeLeft({ expires }: { expires: string }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), TICK_MS);
    return () => clearInterval(id);
  }, []);
  const left = timeLeft(expires, now);
  if (!left) return <span>{expires}</span>;
  return (
    <time dateTime={expires} title={expires} className="relative">
      {left.soon ? (
        <Badge variant="warning">
          <Clock aria-hidden="true" />
          {left.over ? left.text : `expires in ${left.text}`}
        </Badge>
      ) : (
        <span className="text-sm text-muted-foreground">{left.text} left</span>
      )}
    </time>
  );
}
