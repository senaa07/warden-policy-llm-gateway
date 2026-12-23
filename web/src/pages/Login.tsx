import { useState } from "react";
import type { FormEvent, KeyboardEvent } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { ApiError } from "@/api/client";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PasswordInput } from "@/components/ui/password-input";
import { useSession } from "@/auth/session";

// Fixed texts: the server message is never shown.
const MESSAGES: Record<string, string> = {
  LOGIN_FAILED: "Invalid username or password.",
  LOGIN_LOCKED: "Too many failed attempts. Try again later.",
  LOGIN_BUSY: "The server is busy. Try again shortly.",
};

export function Login() {
  const { session, login } = useSession();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [capsLock, setCapsLock] = useState(false);

  if (session) return <Navigate to="/" replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(username, password);
      void navigate("/", { replace: true });
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "";
      setError(MESSAGES[code] ?? "Login failed. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const checkCaps = (e: KeyboardEvent<HTMLInputElement>) => setCapsLock(e.getModifierState("CapsLock"));

  return (
    <main className="flex min-h-screen items-center justify-center p-4 sm:p-6">
      <div className="flex w-full max-w-sm animate-enter flex-col gap-6 pt-16">
        <div className="flex flex-col items-center gap-2 text-center">
          <span className="flex size-12 items-center justify-center rounded-xl bg-primary text-primary-foreground">
            <ShieldCheck aria-hidden="true" className="size-7" />
          </span>
          <h1 className="text-2xl font-semibold tracking-tight">Warden</h1>
          <p className="text-sm text-muted-foreground">
            A policy gateway that checks every step an AI agent takes before it runs.
          </p>
        </div>
        <Card>
          <CardContent>
            <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-4">
              <div className="flex flex-col gap-2">
                <Label htmlFor="username">Username</Label>
                <Input
                  id="username"
                  autoComplete="username"
                  autoCapitalize="none"
                  autoFocus
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  maxLength={64}
                  required
                />
              </div>
              <div className="flex flex-col gap-2">
                <Label htmlFor="password">Password</Label>
                <PasswordInput
                  id="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onKeyDown={checkCaps}
                  onKeyUp={checkCaps}
                  onBlur={() => setCapsLock(false)}
                  maxLength={256}
                  required
                />
                {/* keeps its height, so nothing moves */}
                <p aria-live="polite" className="min-h-4 text-xs font-medium text-warning">
                  {capsLock ? "Caps Lock is on." : ""}
                </p>
              </div>
              <Button type="submit" size="lg" loading={busy}>
                Log in
              </Button>
            </form>
          </CardContent>
        </Card>
        {/* below the card, with its height kept: an error moves nothing */}
        <div className="min-h-16">
          {error && (
            <Alert variant="destructive" className="animate-enter">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </div>
      </div>
    </main>
  );
}
