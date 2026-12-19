import { NavLink, Outlet } from "react-router-dom";
import type { Role } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { useSession } from "@/auth/session";

const links: { to: string; label: string; role?: Role }[] = [
  { to: "/", label: "Chat" },
  { to: "/runs", label: "Runs" },
  { to: "/approvals", label: "Approvals", role: "approver" },
  { to: "/scenarios", label: "Scenarios" },
  { to: "/admin", label: "Admin", role: "admin" },
];

export function Layout() {
  const { session, hasRole, logout } = useSession();
  return (
    <div className="min-h-screen">
      <header className="flex items-center gap-4 px-6 py-3">
        <span className="font-semibold">Warden</span>
        <nav className="flex gap-3 text-sm">
          {links
            .filter((l) => !l.role || hasRole(l.role))
            .map((l) => (
              <NavLink
                key={l.to}
                to={l.to}
                end={l.to === "/"}
                className={({ isActive }) => (isActive ? "font-medium" : "text-muted-foreground")}
              >
                {l.label}
              </NavLink>
            ))}
        </nav>
        <div className="ml-auto flex items-center gap-3 text-sm">
          <span>{session?.principal_id}</span>
          <Button variant="outline" size="sm" onClick={() => void logout()}>
            Log out
          </Button>
        </div>
      </header>
      <Separator />
      <main className="p-6">
        <Outlet />
      </main>
    </div>
  );
}
