import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ApiError, api } from "@/api/client";
import type { AdminUser, AutomaticGroup, Role } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PasswordInput } from "@/components/ui/password-input";
import { SuccessNote } from "@/components/ui/success-note";
import { AdminError } from "@/pages/admin/AdminLayout";

export const MIN_PW = 12; // the server enforces it too
export const usersUrl = "/api/v1/admin/users";
const ROLES: Role[] = ["employee", "approver", "admin"];

export const short = (g: string) => g.replace(/^group:/, "");

function Checks({ legend, options, value, onChange }: {
  legend: string;
  options: string[];
  value: string[];
  onChange: (v: string[]) => void;
}) {
  if (options.length === 0) return null;
  return (
    <fieldset className="min-w-0">
      <legend className="text-sm font-medium">{legend}</legend>
      <div className="flex flex-wrap gap-x-5">
        {options.map((o) => (
          <label key={o} className="flex min-h-10 cursor-pointer items-center gap-2 text-sm break-all">
            <Checkbox
              checked={value.includes(o)}
              onCheckedChange={() => onChange(value.includes(o) ? value.filter((x) => x !== o) : [...value, o])}
            />
            {o}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function RoleGroupChecks(p: {
  groups: string[];
  roles: Role[];
  onRoles: (v: Role[]) => void;
  selected: string[];
  onSelected: (v: string[]) => void;
}) {
  return (
    <>
      <Checks legend="Roles" options={ROLES} value={p.roles} onChange={(v) => p.onRoles(v as Role[])} />
      <Checks legend="Groups" options={p.groups} value={p.selected} onChange={p.onSelected} />
    </>
  );
}

// A rule-based group: shown as text, never a checkbox. The server also refuses an attempt to set one.
export function Automatic({ groups }: { groups: AutomaticGroup[] }) {
  if (groups.length === 0) return null;
  return (
    <ul aria-label="Automatic groups" className="text-xs break-words text-muted-foreground">
      {groups.map((g) => (
        <li key={g.id}>
          {short(g.id)}: automatic: {g.requires.map(short).join(" + ")}
        </li>
      ))}
    </ul>
  );
}

// The password lives only in this form's state and is cleared on submit.
export function PasswordField({ id, value, onChange }: { id: string; value: string; onChange: (v: string) => void }) {
  const tooShort = value !== "" && value.length < MIN_PW;
  return (
    <div className="flex flex-col gap-1">
      <Label htmlFor={id}>Password (at least {MIN_PW} characters)</Label>
      <PasswordInput
        id={id}
        autoComplete="new-password"
        maxLength={256}
        value={value}
        aria-invalid={tooShort}
        aria-describedby={tooShort ? `${id}-short` : undefined}
        onChange={(e) => onChange(e.target.value)}
      />
      {tooShort && (
        <p id={`${id}-short`} className="text-xs text-muted-foreground">
          Too short: {MIN_PW} characters minimum.
        </p>
      )}
    </div>
  );
}

const empty = { id: "", name: "", email: "" };
const FIELDS = [
  ["id", "Id (lowercase letters, digits, - and _)", 32],
  ["name", "Name", 100],
  ["email", "Email", 200],
] as const;

export function CreateUser({ groups, onClose }: { groups: string[]; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState(empty);
  const [roles, setRoles] = useState<Role[]>(["employee"]);
  const [grp, setGrp] = useState<string[]>([]);
  const [password, setPassword] = useState("");
  // The password is read from a ref inside a no-arg mutationFn and blanked at once, so it is
  // never a mutation variable (those stay in the mutation cache).
  const pwRef = useRef("");
  const clearForm = () => {
    setF(empty);
    setRoles(["employee"]);
    setGrp([]);
  };
  const m = useMutation({
    mutationFn: () => {
      const pw = pwRef.current;
      pwRef.current = "";
      return api<AdminUser>(usersUrl, { method: "POST", body: { ...f, roles, groups: grp, password: pw } });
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
          {FIELDS.map(([key, label, max]) => (
            <div key={key} className="flex flex-col gap-1">
              <Label htmlFor={`nu-${key}`}>{label}</Label>
              <Input
                id={`nu-${key}`}
                value={f[key]}
                maxLength={max}
                autoComplete="off"
                onChange={(e) => setF({ ...f, [key]: e.target.value })}
              />
            </div>
          ))}
          <RoleGroupChecks groups={groups} roles={roles} onRoles={setRoles} selected={grp} onSelected={setGrp} />
          <PasswordField id="nu-pw" value={password} onChange={setPassword} />
          {m.isError && <AdminError error={m.error} />}
          {m.isSuccess && <SuccessNote>Created.</SuccessNote>}
          <div className="flex flex-wrap gap-2">
            <Button
              type="submit"
              loading={m.isPending}
              disabled={!f.id || !f.name || !f.email || password.length < MIN_PW}
            >
              Create
            </Button>
            <Button type="button" variant="outline" onClick={onClose}>
              Close
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
