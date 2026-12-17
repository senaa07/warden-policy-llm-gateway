import type { ReactNode } from "react";
import { Navigate } from "react-router-dom";
import type { Role } from "@/api/types";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useSession } from "@/auth/session";

// UI convenience only: the API enforces roles on every route.
export function RequireRole({ role, children }: { role?: Role; children: ReactNode }) {
  const { session, loading, hasRole } = useSession();
  if (loading) return <p className="p-6 text-muted-foreground">Loading...</p>;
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
