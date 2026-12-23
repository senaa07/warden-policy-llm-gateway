import {
  Ban,
  CircleCheck,
  CircleDashed,
  CircleMinus,
  CircleX,
  Clock,
  LoaderCircle,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

type Tone = "success" | "warning" | "destructive" | "info" | "outline";
type Look = [Tone, LucideIcon];

const ok: Look = ["success", CircleCheck];
const waits: Look = ["warning", Clock];
const bad: Look = ["destructive", CircleX];
const blocked: Look = ["destructive", Ban];
const alarm: Look = ["destructive", TriangleAlert];
const caution: Look = ["warning", TriangleAlert];
const working: Look = ["info", LoaderCircle];
const off: Look = ["outline", CircleMinus];
const plain: Look = ["outline", CircleDashed];

// Every status word of the app, in lower case. A word followed by more ("denied CODE",
// "revoked <time>", "waiting approval") is found by its start.
const LOOKS: Record<string, Look> = {
  // runs and outcomes
  queued: waits,
  running: working,
  working,
  waiting: waits,
  waiting_approval: waits,
  completed: ok,
  done: ok,
  failed: bad,
  halted: blocked,
  cancelled: off,
  ended: off,
  "off topic": off,
  "not available": off,
  "not found": off,
  declined: off,
  blocked,
  "outcome unknown": alarm,
  unknown: caution,
  "saved answer": plain,
  // steps, events, policy decisions
  allowed: ok,
  allow: ok,
  permit: ok,
  allow_redacted: caution,
  require_approval: waits,
  denied: blocked,
  deny: blocked,
  pending_approval: waits,
  plan: plain,
  call: working,
  extract: working,
  executing: working,
  succeeded: ok,
  success: ok,
  // approvals
  pending: waits,
  approved: ok,
  confirmed: ok,
  rejected: bad,
  expired: off,
  // tools, policy bundles, agents, users, health
  pending_review: waits,
  candidate: plain,
  quarantined: caution,
  retired: off,
  active: ok,
  inactive: off,
  disabled: blocked,
  revoked: blocked,
  restored: ok,
  ok,
  ready: ok,
  dead: bad,
  down: bad,
  error: bad,
  "audit chain intact": ok,
  "audit chain broken": alarm,
  "audit check unavailable": caution,
  // severity and risk
  critical: alarm,
  high: alarm,
  medium: caution,
  low: plain,
};

// The visible text is exactly `status`; an unknown word is neutral.
function StatusBadge({ status, className }: { status: string; className?: string }) {
  const key = status.toLowerCase();
  const [tone, Icon] = LOOKS[key] ?? LOOKS[key.split(" ")[0] ?? ""] ?? plain;
  return (
    <Badge variant={tone} className={className}>
      <Icon aria-hidden="true" className={cn(Icon === LoaderCircle && "animate-spin")} />
      {status}
    </Badge>
  );
}

export { StatusBadge };
