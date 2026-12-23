import type { AuthEvent } from "@/api/types";
import { EventLog } from "@/pages/admin/EventLog";

// kind -> words and, where the event has an outcome, a word of the shared status map
const KINDS: Record<string, [label: string, tone?: string]> = {
  login_ok: ["Signed in", "success"],
  login_failed: ["Sign-in failed", "failed"],
  login_blocked: ["Sign-in blocked", "blocked"],
  lockout: ["Account locked out", "blocked"],
  logout: ["Signed out"],
  password_changed: ["Password changed"],
  password_failed: ["Password change failed", "failed"],
  password_reset: ["Password reset"],
  user_created: ["User created"],
  user_disabled: ["User disabled", "disabled"],
  user_enabled: ["User enabled", "active"],
  role_changed: ["Roles changed"],
  groups_changed: ["Groups changed"],
  agent_revoked: ["Agent revoked", "revoked"],
  agent_restored: ["Agent restored", "restored"],
  tools_synced: ["Tools synced"],
  tool_approved: ["Tool approved", "approved"],
  policy_activated: ["Policy activated"],
  setting_changed: ["Setting changed"],
  demo_reset: ["Demo data reset"],
  cache_cleared: ["Cache cleared"],
};

export function AuthEvents() {
  return (
    <EventLog<AuthEvent>
      title="Auth events"
      path="auth-events"
      view={(e) => ({
        at: e.at,
        kind: e.kind,
        label: KINDS[e.kind]?.[0],
        tone: KINDS[e.kind]?.[1] ?? null,
        details: e.detail,
        meta: (
          <>
            {e.principal_id && <span>account {e.principal_id}</span>}
            {e.actor_id && <span>by {e.actor_id}</span>}
            {e.ip && <span className="font-mono text-xs text-muted-foreground">{e.ip}</span>}
          </>
        ),
      })}
    />
  );
}
