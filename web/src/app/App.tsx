import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { RequireRole } from "@/app/RequireRole";
import { SessionProvider } from "@/auth/session";
import { Login } from "@/pages/Login";
import { ApprovalDetail } from "@/pages/ApprovalDetail";
import { Approvals } from "@/pages/Approvals";
import { Chat } from "@/pages/Chat";
import { MyRuns } from "@/pages/MyRuns";
import { Placeholder } from "@/pages/Placeholder";
import { AdminLayout } from "@/pages/admin/AdminLayout";
import { Agents } from "@/pages/admin/Agents";
import { AuthEvents } from "@/pages/admin/AuthEvents";
import { Platform } from "@/pages/admin/Platform";
import { Policies } from "@/pages/admin/Policies";
import { SecurityEvents } from "@/pages/admin/SecurityEvents";
import { Tools } from "@/pages/admin/Tools";
import { Trace } from "@/pages/admin/Trace";
import { Users } from "@/pages/admin/Users";
import { Scenarios } from "@/pages/Scenarios";
import { RunRoute } from "@/runs/RunView";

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
          <Route path="*" element={<Placeholder title="Not found" />} />
        </Route>
      </Routes>
    </SessionProvider>
  );
}
