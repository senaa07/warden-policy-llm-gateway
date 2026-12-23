import type { ReactNode } from "react";
import { Navigate } from "react-router-dom";
import type { Role } from "@/api/types";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Skeleton } from "@/components/ui/skeleton";
import { useSession } from "@/auth/session";

// UI convenience only: the API enforces roles on every route.
export function RequireRole({ role, children }: { role?: Role; children: ReactNode }) {
  const { session, loading, hasRole } = useSession();
  if (loading) {
    return (
      <div className="mx-auto max-w-6xl p-6">
        <Skeleton lines={4} />
      </div>
    );
  }
  if (!session) return <Navigate to="/login" replace />;
  if (role && !hasRole(role)) {
    return (
      <Alert variant="destructive" className="m-6 max-w-xl">
        <AlertTitle>Forbidden</AlertTitle>
        <AlertDescription>Your account does not have the {role} role.</AlertDescription>
      </Alert>
    );
  }
  return <>{children}</>;
}
