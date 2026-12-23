import { useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { Bot, KeyRound, ScrollText, Server, ShieldAlert, Users as UsersIcon, Wrench, type LucideIcon } from "lucide-react";
import { ApiError } from "@/api/client";
import { PageBoundary } from "@/app/PageBoundary";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

const links: [string, string, LucideIcon][] = [
  ["tools", "Tools", Wrench],
  ["users", "Users", UsersIcon],
  ["agents", "Agents", Bot],
  ["policies", "Policies", ScrollText],
  ["security-events", "Security events", ShieldAlert],
  ["auth-events", "Auth events", KeyRound],
  ["platform", "Platform", Server],
];

// UI only hides: the API checks the admin role on every route (RequireRole wraps these routes).
export function AdminLayout() {
  const { pathname } = useLocation();
  return (
    <div className="flex flex-col gap-4">
      <nav aria-label="Admin" className="flex flex-wrap gap-1 border-b pb-2">
        {links.map(([to, label, Icon]) => (
          <NavLink
            key={to}
            to={`/admin/${to}`}
            className={({ isActive }) =>
              cn(
                "flex h-9 items-center gap-2 rounded-md px-3 text-sm font-medium transition-[color,background-color,transform] active:scale-[0.97]",
                isActive ? "bg-accent text-primary" : "text-muted-foreground hover:bg-muted hover:text-foreground",
              )
            }
          >
            <Icon aria-hidden="true" className="size-4" />
            {label}
          </NavLink>
        ))}
      </nav>
      <PageBoundary key={pathname}>
        <Outlet />
      </PageBoundary>
    </div>
  );
}

// The API's code and message as text (admin routes use codes such as LAST_ADMIN, TOOL_CHANGED).
export function AdminError({ error }: { error: unknown }) {
  const code = error instanceof ApiError ? error.code : "ERROR";
  const msg = error instanceof ApiError && error.message !== code ? error.message : "";
  return (
    <Alert variant="destructive" className="max-w-2xl">
      <AlertTitle>{code}</AlertTitle>
      {msg && <AlertDescription>{msg}</AlertDescription>}
    </Alert>
  );
}

export const REASON_MAX = 500; // admin_ops.py REASON_MAX

// Inline confirm (no Dialog: it injects a <style> tag). With `withReason` the button stays
// disabled until the reason is non-blank.
export function ConfirmPanel(props: {
  title: string;
  confirmLabel: string;
  withReason?: boolean;
  safe?: boolean; // not a dangerous action (Restore): no red
  pending: boolean;
  error: unknown;
  onConfirm: (reason: string) => void;
  onCancel: () => void;
}) {
  return <ConfirmInner {...props} />;
}

function ConfirmInner(p: Parameters<typeof ConfirmPanel>[0]) {
  const [reason, setReason] = useState("");
  const blocked = p.pending || (p.withReason === true && reason.trim() === "");
  return (
    <div className={`flex animate-enter flex-col gap-2 rounded-lg border bg-card p-3 text-sm ${p.safe ? "" : "border-destructive"}`}>
      <p className="font-medium">{p.title}</p>
      {p.withReason && (
        <>
          <Label htmlFor="confirm-reason">Reason (required)</Label>
          <Textarea
            id="confirm-reason"
            rows={2}
            maxLength={REASON_MAX}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </>
      )}
      {p.error != null && <AdminError error={p.error} />}
      <div className="flex flex-wrap gap-2">
        <Button variant={p.safe ? "default" : "destructive"} size="sm" loading={p.pending} disabled={blocked} onClick={() => p.onConfirm(reason.trim())}>
          {p.confirmLabel}
        </Button>
        <Button variant="outline" size="sm" onClick={p.onCancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}
