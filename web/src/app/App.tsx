import { Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { RequireRole } from "@/app/RequireRole";
import { SessionProvider } from "@/auth/session";
import { Login } from "@/pages/Login";
import { Placeholder } from "@/pages/Placeholder";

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
          <Route index element={<Placeholder title="Chat" />} />
          <Route path="runs" element={<Placeholder title="Runs" />} />
          <Route path="runs/:runId" element={<Placeholder title="Run" />} />
          <Route
            path="approvals"
            element={
              <RequireRole role="approver">
                <Placeholder title="Approvals" />
              </RequireRole>
            }
          />
          <Route
            path="approvals/:approvalId"
            element={
              <RequireRole role="approver">
                <Placeholder title="Approval" />
              </RequireRole>
            }
          />
          <Route path="scenarios" element={<Placeholder title="Scenarios" />} />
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
