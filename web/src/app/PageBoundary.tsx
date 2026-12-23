import { Suspense, type ReactNode } from "react";
import { ErrorBoundary } from "@/app/ErrorBoundary";
import { Skeleton, TableSkeleton } from "@/components/ui/skeleton";

// Around every routed page: the short enter animation (give it a `key` per route), the fallback
// while its chunk loads, and the error boundary.
export function PageBoundary({ children }: { children: ReactNode }) {
  return (
    <div className="animate-enter">
      <ErrorBoundary>
        <Suspense
          fallback={
            <div className="flex flex-col gap-4">
              <Skeleton className="h-8 w-48" />
              <TableSkeleton />
            </div>
          }
        >
          {children}
        </Suspense>
      </ErrorBoundary>
    </div>
  );
}
