import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { ApiError } from "@/api/client";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

const links = [
  ["tools", "Tools"],
  ["users", "Users"],
  ["agents", "Agents"],
  ["policies", "Policies"],
  ["security-events", "Security events"],
  ["auth-events", "Auth events"],
  ["platform", "Platform"],
] as const;

// UI only hides: the API checks the admin role on every route (RequireRole wraps these routes).
export function AdminLayout() {
  return (
    <div className="flex flex-col gap-4">
      <nav className="flex flex-wrap gap-3 text-sm">
        {links.map(([to, label]) => (
          <NavLink
            key={to}
            to={`/admin/${to}`}
            className={({ isActive }) => (isActive ? "font-medium underline" : "text-muted-foreground")}
          >
            {label}
          </NavLink>
        ))}
      </nav>
      <Outlet />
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
    <div className="flex flex-col gap-2 rounded-md border border-destructive p-3 text-sm">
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
      <div className="flex gap-2">
        <Button variant="destructive" size="sm" disabled={blocked} onClick={() => p.onConfirm(reason.trim())}>
          {p.confirmLabel}
        </Button>
        <Button variant="outline" size="sm" onClick={p.onCancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}
