import { Link } from "react-router-dom";
import type { SecurityEvent } from "@/api/types";
import { StatusBadge } from "@/components/ui/status-badge";
import { EventLog } from "@/pages/admin/EventLog";

const KINDS: Record<string, string> = {
  rug_pull: "Tool definition changed",
  egress_blocked: "Outgoing connection blocked",
  repeated_denials: "Run stopped after repeated denials",
  kill_switch: "Agent permissions revoked",
  agent_restored: "Agent restored",
  policy_activated: "Policy activated",
  labels_off_activation: "Policy without labels activated",
  model_drift: "Model changed on disk",
  model_quarantine: "Model quarantined",
  execution_interrupted: "Tool call interrupted",
  execution_result_timeout: "Tool result timed out",
};

function actor(details: unknown): string | null {
  const by = details && typeof details === "object" ? (details as Record<string, unknown>).by : null;
  return typeof by === "string" ? by : null;
}

export function SecurityEvents() {
  return (
    <EventLog<SecurityEvent>
      title="Security events"
      path="security-events"
      view={(e) => ({
        at: e.at,
        kind: e.kind,
        label: KINDS[e.kind],
        tone: e.severity,
        details: e.details,
        meta: (
          <>
            {actor(e.details) && <span>by {actor(e.details)}</span>}
            {e.run_id && (
              <Link
                className="font-mono text-xs break-all text-primary underline underline-offset-4"
                to={`/admin/runs/${encodeURIComponent(e.run_id)}/trace`}
              >
                {e.run_id}
              </Link>
            )}
            <StatusBadge status={e.status} />
          </>
        ),
      })}
    />
  );
}
