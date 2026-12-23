import { agoText } from "@/runs/format";

// "5 minutes ago", "in 2 hours": the past uses the same words as everywhere else (agoText).
function relative(t: number): string {
  const now = Date.now();
  const s = Math.floor((t - now) / 1000);
  if (s <= 60) return agoText(new Date(t).toISOString(), now);
  const plural = (n: number, w: string) => `in ${n} ${w}${n === 1 ? "" : "s"}`;
  if (s < 3600) return plural(Math.floor(s / 60), "minute");
  if (s < 86400) return plural(Math.floor(s / 3600), "hour");
  return plural(Math.floor(s / 86400), "day");
}

// A readable time with the exact ISO value in `title`. Nothing for no value.
function Time({
  iso,
  mode = "relative",
  className,
}: {
  iso: string | null | undefined;
  mode?: "relative" | "local";
  className?: string;
}) {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return <span className={className}>{iso}</span>;
  return (
    <time dateTime={iso} title={iso} className={className}>
      {mode === "local"
        ? new Date(t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
        : relative(t)}
    </time>
  );
}

export { Time };
