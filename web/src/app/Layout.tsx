import { useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { FlaskConical, History, LogOut, MessageSquare, Settings, ShieldCheck, Stamp, type LucideIcon } from "lucide-react";
import type { Role } from "@/api/types";
import { PageBoundary } from "@/app/PageBoundary";
import { Button } from "@/components/ui/button";
import { useSession } from "@/auth/session";
import { cn } from "@/lib/utils";

const links: { to: string; label: string; icon: LucideIcon; role?: Role }[] = [
  { to: "/", label: "Chat", icon: MessageSquare },
  { to: "/runs", label: "Runs", icon: History },
  { to: "/approvals", label: "Approvals", icon: Stamp, role: "approver" },
  { to: "/scenarios", label: "Scenarios", icon: FlaskConical },
  { to: "/admin", label: "Admin", icon: Settings, role: "admin" },
];

export function Layout() {
  const { session, hasRole, logout } = useSession();
  const { pathname } = useLocation();
  const [leaving, setLeaving] = useState(false);
  const roles = session?.roles.filter((r) => r !== "employee").join(", ") || "employee";
  return (
    <div className="min-h-screen">
      <a
        href="#main"
        className="sr-only z-20 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <header className="sticky top-0 z-10 border-b bg-card">
        {/* one navigation: a second row on narrow screens, inline from md on */}
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 px-4 sm:px-6">
          <span className="flex h-14 items-center gap-2 font-semibold">
            <ShieldCheck aria-hidden="true" className="size-5 text-primary" />
            Warden
          </span>
          <nav aria-label="Main" className="order-last flex w-full gap-1 overflow-x-auto pb-1 md:order-none md:w-auto md:pb-0">
            {links
              .filter((l) => !l.role || hasRole(l.role))
              .map(({ to, label, icon: Icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={to === "/"}
                  className={({ isActive }) =>
                    cn(
                      "flex min-h-11 flex-1 flex-col items-center justify-center gap-0.5 rounded-md px-1 text-xs font-medium transition-[color,background-color,transform] active:scale-[0.97] md:h-9 md:min-h-0 md:flex-none md:flex-row md:gap-2 md:px-3 md:text-sm",
                      isActive ? "bg-accent text-primary" : "text-muted-foreground hover:bg-muted hover:text-foreground",
                    )
                  }
                >
                  <Icon aria-hidden="true" className="size-4" />
                  {label}
                </NavLink>
              ))}
          </nav>
          <div className="ml-auto flex h-14 min-w-0 items-center gap-3">
            <p className="flex min-w-0 flex-col text-right leading-tight">
              <span className="max-w-32 truncate text-sm font-medium sm:max-w-56">{session?.principal_id}</span>
              <span className="max-w-32 truncate text-xs text-muted-foreground sm:max-w-56">{roles}</span>
            </p>
            <Button
              variant="outline"
              size="sm"
              loading={leaving}
              onClick={() => {
                setLeaving(true);
                void logout().finally(() => setLeaving(false));
              }}
            >
              <LogOut aria-hidden="true" />
              Log out
            </Button>
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1} className="mx-auto max-w-6xl scroll-mt-28 px-4 py-6 outline-none sm:px-6">
        {/* the admin area keeps its own navigation in place and animates its page only */}
        <PageBoundary key={pathname.startsWith("/admin") ? "admin" : pathname}>
          <Outlet />
        </PageBoundary>
      </main>
    </div>
  );
}
