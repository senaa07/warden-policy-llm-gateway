import { RotateCw } from "lucide-react";
import { ApiError } from "@/api/client";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

// Fail closed: every failed request is shown as a failure, 403 as forbidden. Text only; the
// server message is not shown, only its code.
export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const forbidden = error instanceof ApiError && error.status === 403;
  const code = error instanceof ApiError ? error.code : "ERROR";
  return (
    <Alert variant="destructive" className="max-w-xl">
      <AlertTitle>{forbidden ? "Forbidden" : "Something went wrong"}</AlertTitle>
      <AlertDescription>
        {code}
        {onRetry && !forbidden && (
          <Button variant="outline" size="sm" className="mt-2" onClick={onRetry}>
            <RotateCw aria-hidden="true" />
            Try again
          </Button>
        )}
      </AlertDescription>
    </Alert>
  );
}
