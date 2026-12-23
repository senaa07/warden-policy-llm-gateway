import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";

// `done` and `needs_detail` need no label: the answer and the form say it.
const LABELS: Record<string, string> = {
  off_topic: "Off topic",
  not_available: "Not available",
  not_found: "Not found",
  declined: "Declined",
  blocked: "Blocked",
  unknown: "Outcome unknown",
  failed: "Failed",
};

export function OutcomeLabel({ outcome }: { outcome: string | undefined }) {
  const text = outcome ? LABELS[outcome] : undefined;
  if (!text) return null;
  return <Badge variant={outcome === "unknown" ? "destructive" : "outline"}>{text}</Badge>;
}

export function UnknownWarning() {
  return (
    <Alert variant="destructive">
      <AlertDescription>
        Warden does not know if the transfer went through. Do not repeat it. Check the transactions
        first.
      </AlertDescription>
    </Alert>
  );
}
