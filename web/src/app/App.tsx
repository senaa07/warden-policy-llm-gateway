import { Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { RequireRole } from "@/app/RequireRole";
import { SessionProvider } from "@/auth/session";
import { Login } from "@/pages/Login";
import { ApprovalDetail } from "@/pages/ApprovalDetail";
import { Approvals } from "@/pages/Approvals";
import { Chat } from "@/pages/Chat";
import { MyRuns } from "@/pages/MyRuns";
import { Placeholder } from "@/pages/Placeholder";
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
            path="admin/*"
            element={
              <RequireRole role="admin">
                <Placeholder title="Admin" />
              </RequireRole>
            }
          />
          <Route path="*" element={<Placeholder title="Not found" />} />
        </Route>
      </Routes>
    </SessionProvider>
  );
}
