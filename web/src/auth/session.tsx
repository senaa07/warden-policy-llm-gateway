import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError, api, setCsrfToken, setOnUnauthorized } from "@/api/client";
import type { Role, Session } from "@/api/types";
import { queryClient } from "@/app/queryClient";

interface SessionCtx {
  session: Session | null;
  loading: boolean;
  login(username: string, password: string): Promise<void>;
  logout(): Promise<void>;
  hasRole(role: Role): boolean;
}

const Ctx = createContext<SessionCtx | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  const drop = useCallback(() => {
    queryClient.clear();
    setCsrfToken(null);
    setSession(null);
  }, []);

  useEffect(() => {
    setOnUnauthorized(() => {
      drop();
      void navigate("/login", { replace: true });
    });
  }, [drop, navigate]);

  useEffect(() => {
    let alive = true;
    api<Session>("/api/v1/session")
      .then((s) => {
        if (!alive) return;
        setCsrfToken(s.csrf_token);
        setSession(s);
      })
      .catch(() => {
        // 401 (no session) or any failure: stay logged out, never assume a session
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    await api("/api/v1/login", { method: "POST", body: { username, password } });
    const s = await api<Session>("/api/v1/session");
    setCsrfToken(s.csrf_token);
    setSession(s);
  }, []);

  const logout = useCallback(async () => {
    try {
      await api<void>("/api/v1/logout", { method: "POST" });
    } catch (e) {
      // the local state is dropped either way; a failed logout is not shown as success of the
      // server side, but the UI never keeps a session it asked to end
      if (!(e instanceof ApiError)) throw e;
    } finally {
      drop();
      void navigate("/login", { replace: true });
    }
  }, [drop, navigate]);

  const value = useMemo<SessionCtx>(
    () => ({
      session,
      loading,
      login,
      logout,
      hasRole: (r: Role) => session?.roles.includes(r) ?? false,
    }),
    [session, loading, login, logout],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionCtx {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession outside SessionProvider");
  return v;
}
