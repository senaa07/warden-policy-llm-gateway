import type { Ref, RunEvent } from "@/runs/events";

// Response shapes of the browser API (services/api/src/warden_api/web/*) and the firewall
// approvals View (firewall/internal/approvals). Field names are the server's, exactly.

export type Role = "employee" | "approver" | "admin";

export interface Session {
  principal_id: string;
  roles: string[];
  csrf_token: string;
}

export interface LoginResponse {
  principal_id: string;
  roles: string[];
}

export type RunStatus = string;

export interface RunSummary {
  run_id: string;
  user_id: string;
  status: RunStatus;
  source: string;
  started_at: string | null;
  ended_at: string | null;
  cached?: boolean;
  cancelled?: boolean;
}
export interface RunList {
  runs: RunSummary[];
}

export interface RunApproval {
  approval_id: string;
  tool: string;
  status: string;
  expires_at: string | null;
  decided_at: string | null;
  comment?: string | null;
  kind?: ApprovalKind;
}

export type ApprovalKind = "user_confirm" | "approver";

export interface MissingDetail {
  tool: string;
  arg: string;
  label?: string;
  question?: string;
}

export interface RunResult {
  outcome: string;
  code: string;
  missing?: MissingDetail[];
}

export interface Confirmation {
  approval_id: string;
  tool: string;
  args: { recipient_iban: string; amount: string | number; currency: string; memo?: string | null };
  expires_at: string;
}

export interface RunView extends RunSummary {
  planner_model: string | null;
  plan_tools: string[];
  error_code: string | null;
  answer_parts: Ref[];
  approvals: RunApproval[];
  cached: boolean;
  cached_at: string | null;
  can_confirm_restricted: boolean;
  // guided actions: absent from an older server
  result?: RunResult | null;
  confirmation?: Confirmation | null;
}

export interface CacheStats {
  enabled: boolean;
  worker_healthy: boolean | null;
  outbox_rows: number;
  entries: number | null;
  memory_bytes: number | null;
  hits: number;
  misses: number;
  running: number | null;
  waiting: number | null;
  answers: { saved: number | null; hits: number; misses: number; similar: number };
  parked: number | null;
  stages: Record<string, StageStats> | null;
  limits: {
    run_limit: number;
    run_window_s: number;
    in_flight_max: number;
    queue_max: number;
    answer_ttl_s: number;
  };
}

export interface StageStats {
  waiting: number;
  working: number;
  limit: number; // now: halved while the model server is busy
  configured?: number;
  utilisation: number;
  oldest_wait_ms: number;
  retries: number;
  dead: number;
}

export type ValueReveal =
  | {
      state: "shown";
      content: string;
      python?: { failed: boolean; images: { name: string; file_id: string }[] };
    }
  | { state: "withheld" }
  | { state: "expired" };

export interface TraceToolCall {
  tool_call_id: string;
  step: number;
  tool: string;
  status: string;
  error_code: string | null;
  executor: string | null;
  approval_id: string | null;
  output_value_id: string | null;
  arg_names: string[];
  created_at: string | null;
  finished_at: string | null;
}
export interface TraceDecision {
  id: string;
  tool_call_id: string | null;
  stage: string;
  effect: string;
  reasons: string[];
  decided_at: string | null;
  chain_seq: number;
  row_hash: string;
}
export interface TraceApproval {
  approval_id: string;
  tool_call_id: string;
  status: string;
  requested_from: string | null;
  decided_by: string | null;
  decided_at: string | null;
  expires_at: string | null;
}
export interface RunTrace {
  run_id: string;
  user_id: string;
  status: RunStatus;
  run_events: RunEvent[];
  tool_calls: TraceToolCall[];
  policy_decisions: TraceDecision[];
  approvals: TraceApproval[];
  audit_chain_ok: boolean | null;
  langfuse_url?: string;
}

// firewall approvals View (served through /api/v1/approvals)
export interface ProvenanceLabel {
  integrity?: string;
  confidentiality?: string;
  readers?: string[];
  endorsed?: boolean;
  tags?: string[];
}
export interface ProvenanceArg {
  label?: ProvenanceLabel;
  producer?: string;
  literal?: boolean;
  type?: string;
  value_id?: string;
  classification?: { source?: string; reason?: string };
  literal_sealed?: boolean;
  preview?: string;
  preview_withheld?: "non_public" | "not_a_reader" | "unavailable";
}
export interface ShownProvenance {
  tool: string;
  run_user: string;
  reasons: string[];
  args: Record<string, ProvenanceArg>;
}
export interface ApprovalView {
  id: string;
  tool_call_id: string;
  run_id: string;
  run_user: string;
  tool: string;
  status: string;
  reasons: string[];
  requested_from: string;
  shown_provenance: ShownProvenance;
  expires_at: string;
  decided_by?: string;
  decided_at?: string;
  comment?: string;
  kind?: ApprovalKind;
}
export interface ApprovalList {
  approvals: ApprovalView[];
}
export interface DecideRequest {
  decision: "approve" | "reject";
  comment: string;
}

export interface AutomaticGroup {
  id: string;
  requires: string[];
}
export interface AdminUser {
  id: string;
  name: string;
  email: string;
  roles: Role[];
  groups: string[];
  automatic_groups: AutomaticGroup[];
  disabled: boolean;
}
export interface AdminUserList {
  users: AdminUser[];
  groups: string[]; // every group an admin may set (not the automatic ones), also those without members
}
export interface AdminAgent {
  id: string;
  owner_id: string | null;
  purpose: string | null;
  policy_bundle_id: string | null;
  suspended_at: string | null;
}
export interface AdminAgentList {
  agents: AdminAgent[];
}
export interface SecurityEvent {
  id: number;
  kind: string;
  severity: string;
  run_id: string | null;
  details: unknown;
  status: string;
  at: string;
}
export interface AuthEvent {
  id: number;
  at: string;
  kind: string;
  principal_id: string | null;
  actor_id: string | null;
  ip: string | null;
  detail: unknown;
}
export interface PolicyBundle {
  name: string;
  version: string | number;
  status: string;
  sha256: string;
  activated_at: string | null;
}
export interface PolicyList {
  policies: PolicyBundle[];
}
export interface Usage {
  calls_5h: number;
  max_calls_5h: number;
  tokens_day: number;
  max_tokens_day: number;
}
export type HealthMap = Record<string, string>;
export interface ChatPlanner {
  value: "local" | "claude";
  updated_by: string | null;
  updated_at: string | null;
}
export interface DemoReset {
  status: string;
}

// firewall tool registry (served through /api/v1/admin/tools*)
export interface ToolSink {
  [k: string]: unknown;
}
export interface ToolDef {
  id: string;
  server: string;
  tool_name: string;
  version: number;
  description: string;
  input_schema: unknown;
  definition_sha256: string;
  risk: string;
  output_confidentiality: string;
  status: string;
  approved_by?: string;
  sinks: ToolSink[] | null;
  annotation?: unknown;
  annotation_sha256?: string;
}
export interface ToolList {
  tools: ToolDef[];
}
export interface ToolFieldChange {
  field: string;
  old: unknown;
  new: unknown;
}
export interface ToolDiff {
  id: string;
  tool_name: string;
  version: number;
  status: string;
  definition_sha256: string;
  annotation_sha256?: string;
  previous: { id: string; version: number; status: string } | null;
  changes: ToolFieldChange[];
  current?: {
    description: string;
    input_schema: unknown;
    risk: string;
    output_confidentiality: string;
    sinks: unknown;
    annotation: unknown;
  };
}
export interface ToolSyncReport {
  server: string;
  inserted: string[];
  unchanged: string[];
  quarantined: string[];
  updated: string[];
}
export interface ToolSyncResult {
  reports: ToolSyncReport[];
  failures: Record<string, string>;
}
export interface SecurityEventList {
  events: SecurityEvent[];
}
export interface AuthEventList {
  events: AuthEvent[];
}
export interface AuditVerify {
  [k: string]: unknown;
}
