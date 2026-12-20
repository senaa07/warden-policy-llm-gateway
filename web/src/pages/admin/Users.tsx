import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api } from "@/api/client";
import type { AdminUser, AdminUserList, AutomaticGroup, Role } from "@/api/types";
import { ErrorState } from "@/app/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { AdminError, ConfirmPanel } from "@/pages/admin/AdminLayout";

const ROLES: Role[] = ["employee", "approver", "admin"];
const MIN_PW = 12; // the server enforces it too
const base = "/api/v1/admin/users";

function toggle<T>(list: T[], v: T): T[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

function Checks({
  options,
  value,
  onChange,
}: {
  options: string[];
  value: string[];
  onChange: (v: string[]) => void;
}) {
  return (
    <div className="flex flex-wrap gap-3">
      {options.map((o) => (
        <label key={o} className="flex items-center gap-1 text-sm">
          <Checkbox checked={value.includes(o)} onCheckedChange={() => onChange(toggle(value, o))} />
          {o}
        </label>
      ))}
    </div>
  );
}

const short = (g: string) => g.replace(/^group:/, "");

// A rule-based group: shown as text, never a checkbox. The server also refuses an attempt to set one.
function Automatic({ groups }: { groups: AutomaticGroup[] }) {
  if (groups.length === 0) return null;
  return (
    <ul aria-label="Automatic groups" className="text-sm text-muted-foreground">
      {groups.map((g) => (
        <li key={g.id}>
          {short(g.id)}: automatic: {g.requires.map(short).join(" + ")}
        </li>
      ))}
    </ul>
  );
}

// The password lives only in this form's state and is cleared on submit.
function PasswordField({ id, value, onChange }: { id: string; value: string; onChange: (v: string) => void }) {
  return (
    <div className="flex flex-col gap-1">
      <Label htmlFor={id}>Password (at least {MIN_PW} characters)</Label>
      <Input
        id={id}
        type="password"
        autoComplete="new-password"
        maxLength={256}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}

function CreateUser({ groups }: { groups: string[] }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ id: "", name: "", email: "" });
  const [roles, setRoles] = useState<Role[]>(["employee"]);
  const [grp, setGrp] = useState<string[]>([]);
  const [password, setPassword] = useState("");
  // The password is read from a ref inside a no-arg mutationFn and blanked at once, so it is
  // never a mutation variable (those stay in the mutation cache).
  const pwRef = useRef("");
  const clearForm = () => {
    setF({ id: "", name: "", email: "" });
    setRoles(["employee"]);
    setGrp([]);
  };
  const m = useMutation({
    mutationFn: () => {
      const pw = pwRef.current;
      pwRef.current = "";
      return api<AdminUser>(base, { method: "POST", body: { ...f, roles, groups: grp, password: pw } });
    },
    onSuccess: clearForm,
    // saved but the firewalls were not told: the user exists, so a retry would be USER_EXISTS
    onError: (e) => {
      if (e instanceof ApiError && e.code === "LABELS_NOT_REFRESHED") clearForm();
    },
    onSettled: () => void qc.invalidateQueries({ queryKey: ["admin", "users"] }),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    pwRef.current = password;
    setPassword(""); // never kept after submit
    m.mutate();
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>New user</CardTitle>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="flex max-w-xl flex-col gap-3">
          <Label htmlFor="nu-id">Id (lowercase letters, digits, - and _)</Label>
          <Input id="nu-id" value={f.id} maxLength={32} onChange={(e) => setF({ ...f, id: e.target.value })} />
          <Label htmlFor="nu-name">Name</Label>
          <Input id="nu-name" value={f.name} maxLength={100} onChange={(e) => setF({ ...f, name: e.target.value })} />
          <Label htmlFor="nu-email">Email</Label>
          <Input id="nu-email" value={f.email} maxLength={200} onChange={(e) => setF({ ...f, email: e.target.value })} />
          <Checks options={ROLES} value={roles} onChange={(v) => setRoles(v as Role[])} />
          <Checks options={groups} value={grp} onChange={setGrp} />
          <PasswordField id="nu-pw" value={password} onChange={setPassword} />
          {password !== "" && password.length < MIN_PW && (
            <p className="text-xs text-muted-foreground">Too short: {MIN_PW} characters minimum.</p>
          )}
          {m.isError && <AdminError error={m.error} />}
          {m.isSuccess && <p className="text-sm">Created.</p>}
          <Button
            type="submit"
            className="self-start"
            disabled={m.isPending || !f.id || !f.name || !f.email || password.length < MIN_PW}
          >
            Create
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

type Panel = "roles" | "disable" | "password" | null;

function UserRow({ u, groups }: { u: AdminUser; groups: string[] }) {
  const qc = useQueryClient();
  const [panel, setPanel] = useState<Panel>(null);
  const [roles, setRoles] = useState<Role[]>(u.roles);
  const [grp, setGrp] = useState<string[]>(u.groups);
  const [password, setPassword] = useState("");
  const done = () => {
    setPanel(null);
    void qc.invalidateQueries({ queryKey: ["admin", "users"] });
  };
  const patch = useMutation({
    mutationFn: (body: object) => api<AdminUser>(`${base}/${encodeURIComponent(u.id)}`, { method: "PATCH", body }),
    onSuccess: done,
    // LABELS_NOT_REFRESHED (503) means saved: refetch either way
    onError: () => void qc.invalidateQueries({ queryKey: ["admin", "users"] }),
  });
  const pwRef = useRef("");
  const reset = useMutation({
    mutationFn: () => {
      const pw = pwRef.current;
      pwRef.current = "";
      return api<void>(`${base}/${encodeURIComponent(u.id)}/password`, {
        method: "POST",
        body: { password: pw },
      });
    },
    onSuccess: () => setPanel(null),
  });
  const close = () => {
    setPanel(null);
    setPassword("");
    patch.reset();
    reset.reset();
  };
  return (
    <>
      <TableRow>
        <TableCell className="font-mono">{u.id}</TableCell>
        <TableCell>{u.name}</TableCell>
        <TableCell>{u.email}</TableCell>
        <TableCell>{u.roles.join(", ")}</TableCell>
        <TableCell className="max-w-xs break-words">
          {u.groups.join(", ")}
          <Automatic groups={u.automatic_groups} />
        </TableCell>
        <TableCell>{u.disabled ? <Badge variant="destructive">disabled</Badge> : <Badge variant="secondary">active</Badge>}</TableCell>
        <TableCell className="flex flex-wrap gap-1">
          <Button variant="outline" size="sm" onClick={() => {
              setRoles(u.roles);
              setGrp(u.groups);
              setPanel("roles");
            }}>
            Roles and groups
          </Button>
          <Button variant="outline" size="sm" onClick={() => setPanel("password")}>
            Reset password
          </Button>
          {u.disabled ? (
            <Button variant="outline" size="sm" disabled={patch.isPending} onClick={() => patch.mutate({ disabled: false })}>
              Enable
            </Button>
          ) : (
            <Button variant="outline" size="sm" onClick={() => setPanel("disable")}>
              Disable
            </Button>
          )}
        </TableCell>
      </TableRow>
      {(panel !== null || (patch.isError && panel === null)) && (
        <TableRow>
          <TableCell colSpan={7}>
            {panel === "roles" && (
              <div className="flex max-w-2xl flex-col gap-2">
                <Checks options={ROLES} value={roles} onChange={(v) => setRoles(v as Role[])} />
                <Checks options={groups} value={grp} onChange={setGrp} />
                <Automatic groups={u.automatic_groups} />
                {patch.isError && <AdminError error={patch.error} />}
                <div className="flex gap-2">
                  <Button size="sm" disabled={patch.isPending} onClick={() => patch.mutate({ roles, groups: grp })}>
                    Save
                  </Button>
                  <Button size="sm" variant="outline" onClick={close}>
                    Cancel
                  </Button>
                </div>
              </div>
            )}
            {panel === "disable" && (
              <ConfirmPanel
                title={`Disable ${u.id}? Their sessions end now.`}
                confirmLabel="Disable user"
                pending={patch.isPending}
                error={patch.error}
                onConfirm={() => patch.mutate({ disabled: true })}
                onCancel={close}
              />
            )}
            {panel === "password" && (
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
                <div className="flex gap-2">
                  <Button type="submit" size="sm" disabled={reset.isPending || password.length < MIN_PW}>
                    Set password
                  </Button>
                  <Button type="button" size="sm" variant="outline" onClick={close}>
                    Cancel
                  </Button>
                </div>
              </form>
            )}
            {panel === null && patch.isError && <AdminError error={patch.error} />}
          </TableCell>
        </TableRow>
      )}
    </>
  );
}

export function Users() {
  const q = useQuery({
    queryKey: ["admin", "users"],
    queryFn: ({ signal }) => api<AdminUserList>(base, { signal }),
  });
  if (q.isError) return <ErrorState error={q.error} />;
  const users = q.data?.users ?? [];
  // all settable groups come from the server, so a group nobody is in yet (the CEO between two holders) can still be given
  const groups = q.data?.groups ?? [];
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-semibold">Users</h1>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Id</TableHead>
            <TableHead>Name</TableHead>
            <TableHead>Email</TableHead>
            <TableHead>Roles</TableHead>
            <TableHead>Groups</TableHead>
            <TableHead>State</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {users.map((u) => (
            <UserRow key={u.id} u={u} groups={groups} />
          ))}
        </TableBody>
      </Table>
      {q.isPending && <p className="text-sm text-muted-foreground">Loading...</p>}
      <CreateUser groups={groups} />
    </div>
  );
}
