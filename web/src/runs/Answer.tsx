import { useQuery } from "@tanstack/react-query";
import { api } from "@/api/client";
import type { ValueReveal } from "@/api/types";
import type { Ref } from "@/runs/events";
import { RefBadges } from "@/runs/RunTimeline";

// Content only ever comes from the reveal route; a withheld or expired part is said plainly.
function Part({ runId, r }: { runId: string; r: Ref }) {
  const q = useQuery({
    queryKey: ["run", runId, "value", r.value_id],
    queryFn: ({ signal }) =>
      api<ValueReveal>(
        `/api/v1/runs/${encodeURIComponent(runId)}/values/${encodeURIComponent(r.value_id)}`,
        { signal },
      ),
    staleTime: Infinity,
  });
  let body;
  if (q.isPending) body = <p className="text-sm text-muted-foreground">Loading...</p>;
  else if (q.isError) body = <p className="text-sm text-destructive">This part could not be loaded.</p>;
  else if (q.data.state === "shown") body = <p className="whitespace-pre-wrap">{q.data.content}</p>;
  else if (q.data.state === "withheld")
    body = <p className="text-sm italic">Withheld: you are not a permitted reader of this part.</p>;
  else body = <p className="text-sm italic">Expired: this content is no longer available.</p>;
  return (
    <div className="flex flex-col gap-2">
      {body}
      <RefBadges r={r} />
    </div>
  );
}

export function Answer({ runId, parts }: { runId: string; parts: Ref[] }) {
  if (parts.length === 0) return null;
  return (
    <div className="flex flex-col gap-4">
      {parts.map((r) => (
        <Part key={r.value_id} runId={runId} r={r} />
      ))}
    </div>
  );
}
