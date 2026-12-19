import { ApiError } from "@/api/client";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";

// Fail closed: every failed request is shown as a failure, 403 as forbidden. Text only; the
// server message is not shown, only its code.
export function ErrorState({ error }: { error: unknown }) {
  const forbidden = error instanceof ApiError && error.status === 403;
  const code = error instanceof ApiError ? error.code : "ERROR";
  return (
    <Alert variant="destructive" className="max-w-xl">
      <AlertTitle>{forbidden ? "Forbidden" : "Something went wrong"}</AlertTitle>
      <AlertDescription>{code}</AlertDescription>
    </Alert>
  );
}
