import { cn } from "@/lib/utils";

const bar = "animate-pulse rounded-md bg-muted-foreground/15";

// One loading region: `lines` bars, each with the given size. Give one view one or two of these.
function Skeleton({ lines = 1, className }: { lines?: number; className?: string }) {
  return (
    <div role="status" className="flex flex-col gap-2">
      <span className="sr-only">Loading</span>
      {Array.from({ length: lines }, (_, i) => (
        <div key={i} aria-hidden="true" className={cn(bar, "h-4", lines > 1 && i === lines - 1 && "w-2/3", className)} />
      ))}
    </div>
  );
}

function TableSkeleton({ rows = 5, cols = 4 }: { rows?: number; cols?: number }) {
  return (
    <div role="status" className="overflow-hidden rounded-lg border bg-card">
      <span className="sr-only">Loading</span>
      <div aria-hidden="true">
        <div className="h-10 bg-muted" />
        {Array.from({ length: rows }, (_, r) => (
          <div key={r} className="flex h-11 items-center gap-6 border-t px-3">
            {Array.from({ length: cols }, (_, c) => (
              <div key={c} className={cn(bar, "h-4 flex-1")} />
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

export { Skeleton, TableSkeleton };
