import { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { UserPlus, Users as UsersIcon } from "lucide-react";
import { api } from "@/api/client";
import type { AdminUser, AdminUserList, Role } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PageHeader } from "@/components/ui/page-header";
import { TableSkeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import { SuccessNote } from "@/components/ui/success-note";
import { AdminError, ConfirmPanel } from "@/pages/admin/AdminLayout";
import { FocusPanel } from "@/pages/admin/FocusPanel";
import { Automatic, CreateUser, MIN_PW, PasswordField, RoleGroupChecks, usersUrl } from "@/pages/admin/UserForms";

type Panel = "roles" | "disable" | "password" | null;

function UserRow({ u, groups }: { u: AdminUser; groups: string[] }) {
  const qc = useQueryClient();
  const [panel, setPanel] = useState<Panel>(null);
  const [roles, setRoles] = useState<Role[]>(u.roles);
  const [grp, setGrp] = useState<string[]>(u.groups);
  const [password, setPassword] = useState("");
  const url = `${usersUrl}/${encodeURIComponent(u.id)}`;
  const refetch = () => void qc.invalidateQueries({ queryKey: ["admin", "users"] });
  const patch = useMutation({
    mutationFn: (body: { roles?: Role[]; groups?: string[]; disabled?: boolean }) =>
      api<AdminUser>(url, { method: "PATCH", body }),
    onSuccess: () => {
      setPanel(null);
      refetch();
    },
    // LABELS_NOT_REFRESHED (503) means saved: refetch either way
    onError: refetch,
  });
  const pwRef = useRef("");
  const reset = useMutation({
    mutationFn: () => {
      const pw = pwRef.current;
      pwRef.current = "";
      return api<void>(`${url}/password`, { method: "POST", body: { password: pw } });
    },
    onSuccess: () => setPanel(null),
  });
  const clear = () => {
    setPassword("");
    patch.reset();
    reset.reset();
  };
  const close = () => {
    clear();
    setPanel(null);
  };
  const openPanel = (p: Panel, opener: HTMLElement) => {
    opener.focus();
    clear();
    setRoles(u.roles);
    setGrp(u.groups);
    setPanel(p);
  };
  const saved = patch.variables?.disabled;
  return (
    <li className="flex animate-item flex-col gap-3 p-3 sm:px-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 basis-60">
          <p className="flex flex-wrap items-center gap-2">
            <span className="font-semibold break-words">{u.name}</span>
            <span className="font-mono text-xs break-all text-muted-foreground">{u.id}</span>
            <StatusBadge status={u.disabled ? "disabled" : "active"} />
            {u.roles.map((r) => (
              <Badge key={r} variant="secondary">
                {r}
              </Badge>
            ))}
          </p>
          <p className="text-sm break-all text-muted-foreground">{u.email}</p>
          {u.groups.length > 0 && <p className="text-xs break-words">{u.groups.join(", ")}</p>}
          <Automatic groups={u.automatic_groups} />
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            aria-expanded={panel === "roles"}
            onClick={(e) => openPanel("roles", e.currentTarget)}
          >
            Roles and groups
          </Button>
          <Button
            variant="outline"
            size="sm"
            aria-expanded={panel === "password"}
            onClick={(e) => openPanel("password", e.currentTarget)}
          >
            Reset password
          </Button>
          {u.disabled ? (
            <Button
              variant="outline"
              size="sm"
              loading={patch.isPending && panel === null}
              onClick={() => {
                close();
                patch.mutate({ disabled: false });
              }}
            >
              Enable
            </Button>
          ) : (
            <Button
              variant="outline"
              size="sm"
              className="text-destructive hover:text-destructive"
              aria-expanded={panel === "disable"}
              onClick={(e) => openPanel("disable", e.currentTarget)}
            >
              Disable
            </Button>
          )}
        </div>
      </div>
      {panel === "roles" && (
        <FocusPanel key="roles" label={`Roles and groups of ${u.id}`} className="rounded-lg border bg-muted/40 p-3">
          <div className="flex flex-col gap-2">
            <RoleGroupChecks groups={groups} roles={roles} onRoles={setRoles} selected={grp} onSelected={setGrp} />
            <Automatic groups={u.automatic_groups} />
            {patch.isError && <AdminError error={patch.error} />}
            <div className="flex flex-wrap gap-2">
              <Button size="sm" loading={patch.isPending} onClick={() => patch.mutate({ roles, groups: grp })}>
                Save
              </Button>
              <Button size="sm" variant="outline" onClick={close}>
                Cancel
              </Button>
            </div>
          </div>
        </FocusPanel>
      )}
      {panel === "disable" && (
        <FocusPanel key="disable" label={`Disable ${u.id}`} className="max-w-xl">
          <ConfirmPanel
            title={`Disable ${u.id}? Their sessions end now.`}
            confirmLabel="Disable user"
            pending={patch.isPending}
            error={patch.error}
            onConfirm={() => patch.mutate({ disabled: true })}
            onCancel={close}
          />
        </FocusPanel>
      )}
      {panel === "password" && (
        <FocusPanel key="password" label={`Reset password of ${u.id}`} className="rounded-lg border bg-muted/40 p-3">
          <form
            className="flex max-w-md flex-col gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              pwRef.current = password;
              setPassword("");
              reset.mutate();
            }}
          >
            <PasswordField id={`pw-${u.id}`} value={password} onChange={setPassword} />
            {reset.isError && <AdminError error={reset.error} />}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" size="sm" loading={reset.isPending} disabled={password.length < MIN_PW}>
                Set password
              </Button>
              <Button type="button" size="sm" variant="outline" onClick={close}>
                Cancel
              </Button>
            </div>
          </form>
        </FocusPanel>
      )}
      {panel === null && patch.isError && <AdminError error={patch.error} />}
      {patch.isSuccess && (
        <SuccessNote>{saved === undefined ? "Saved." : saved ? "User disabled." : "User enabled."}</SuccessNote>
      )}
      {reset.isSuccess && <SuccessNote>Password set.</SuccessNote>}
    </li>
  );
}

export function Users() {
  const [creating, setCreating] = useState(false);
  const [text, setText] = useState("");
  const q = useQuery({
    queryKey: ["admin", "users"],
    queryFn: ({ signal }) => api<AdminUserList>(usersUrl, { signal }),
  });
  const users = q.data?.users ?? [];
  // all settable groups come from the server, so a group nobody is in yet (the CEO between two holders) can still be given
  const groups = q.data?.groups ?? [];
  const needle = text.trim().toLowerCase();
  const shown = users.filter((u) =>
    [u.id, u.name, u.email, ...u.roles, ...u.groups].some((s) => s.toLowerCase().includes(needle)),
  );
  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Users"
        description="Who can sign in, with which roles and groups."
        actions={
          q.data && (
            <Button
              aria-expanded={creating}
              onClick={(e) => {
                e.currentTarget.focus();
                setCreating(true);
              }}
            >
              <UserPlus aria-hidden="true" />
              New user
            </Button>
          )
        }
      />
      {creating && (
        <FocusPanel label="New user">
          <CreateUser groups={groups} onClose={() => setCreating(false)} />
        </FocusPanel>
      )}
      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : q.isPending ? (
        <TableSkeleton rows={5} cols={4} />
      ) : users.length === 0 ? (
        <EmptyState icon={UsersIcon} title="No users">
          Create the first one with New user.
        </EmptyState>
      ) : (
        <>
          <div className="flex max-w-sm flex-col gap-1">
            <Label htmlFor="user-filter">Filter by id, name, email, role or group</Label>
            <Input id="user-filter" type="search" value={text} onChange={(e) => setText(e.target.value)} />
          </div>
          {shown.length === 0 ? (
            <EmptyState icon={UsersIcon} title="No user matches">
              Change or clear the filter.
            </EmptyState>
          ) : (
            <ul className="divide-y rounded-lg border bg-card">
              {shown.map((u) => (
                <UserRow key={u.id} u={u} groups={groups} />
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
