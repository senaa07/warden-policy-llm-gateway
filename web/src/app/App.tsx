import { lazy } from "react";
import { Link, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { RequireRole } from "@/app/RequireRole";
import { SessionProvider } from "@/auth/session";
import { PageHeader } from "@/components/ui/page-header";
import { Login } from "@/pages/Login";
import { Chat } from "@/pages/Chat";
import { RunRoute } from "@/runs/RunView";

// Chat, a run and the login are in the first load; every other page is fetched when opened.
const ApprovalDetail = lazy(() => import("@/pages/ApprovalDetail").then((x) => ({ default: x.ApprovalDetail })));
const Approvals = lazy(() => import("@/pages/Approvals").then((x) => ({ default: x.Approvals })));
const MyRuns = lazy(() => import("@/pages/MyRuns").then((x) => ({ default: x.MyRuns })));
const Scenarios = lazy(() => import("@/pages/Scenarios").then((x) => ({ default: x.Scenarios })));
const AdminLayout = lazy(() => import("@/pages/admin/AdminLayout").then((x) => ({ default: x.AdminLayout })));
const Agents = lazy(() => import("@/pages/admin/Agents").then((x) => ({ default: x.Agents })));
const AuthEvents = lazy(() => import("@/pages/admin/AuthEvents").then((x) => ({ default: x.AuthEvents })));
const Platform = lazy(() => import("@/pages/admin/Platform").then((x) => ({ default: x.Platform })));
const Policies = lazy(() => import("@/pages/admin/Policies").then((x) => ({ default: x.Policies })));
const SecurityEvents = lazy(() => import("@/pages/admin/SecurityEvents").then((x) => ({ default: x.SecurityEvents })));
const Tools = lazy(() => import("@/pages/admin/Tools").then((x) => ({ default: x.Tools })));
const Trace = lazy(() => import("@/pages/admin/Trace").then((x) => ({ default: x.Trace })));
const Users = lazy(() => import("@/pages/admin/Users").then((x) => ({ default: x.Users })));

export function App() {
  return (
    <SessionProvider>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          element={
            <RequireRole>
              <Layout />
            </RequireRole>
          }
        >
          <Route index element={<Chat />} />
          <Route path="runs" element={<MyRuns />} />
          <Route path="runs/:runId" element={<RunRoute />} />
          <Route
            path="approvals"
            element={
              <RequireRole role="approver">
                <Approvals />
              </RequireRole>
            }
          />
          <Route
            path="approvals/:approvalId"
            element={
              <RequireRole role="approver">
                <ApprovalDetail />
              </RequireRole>
            }
          />
          <Route path="scenarios" element={<Scenarios />} />
          <Route
            path="admin"
            element={
              <RequireRole role="admin">
                <AdminLayout />
              </RequireRole>
            }
          >
            <Route index element={<Navigate to="tools" replace />} />
            <Route path="tools" element={<Tools />} />
            <Route path="users" element={<Users />} />
            <Route path="agents" element={<Agents />} />
            <Route path="policies" element={<Policies />} />
            <Route path="security-events" element={<SecurityEvents />} />
            <Route path="auth-events" element={<AuthEvents />} />
            <Route path="platform" element={<Platform />} />
            <Route path="runs/:runId/trace" element={<Trace />} />
          </Route>
          <Route path="*" element={
              <>
                <PageHeader title="Not found" description="This page does not exist." />
                <Link className="mt-4 inline-block text-primary underline underline-offset-4" to="/">
                  Go to Chat
                </Link>
              </>
            } />
        </Route>
      </Routes>
    </SessionProvider>
  );
}
