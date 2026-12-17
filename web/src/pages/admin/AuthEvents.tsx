import type { AuthEvent } from "@/api/types";
import { JsonText } from "@/components/JsonText";
import { TableCell, TableRow } from "@/components/ui/table";
import { EventLog } from "@/pages/admin/EventLog";

export function AuthEvents() {
  return (
    <EventLog<AuthEvent>
      title="Auth events"
      path="auth-events"
      heads={["At", "Kind", "Principal", "Actor", "IP", "Detail"]}
      row={(e) => (
        <TableRow key={e.id}>
          <TableCell className="whitespace-nowrap">{e.at}</TableCell>
          <TableCell>{e.kind}</TableCell>
          <TableCell>{e.principal_id ?? ""}</TableCell>
          <TableCell>{e.actor_id ?? ""}</TableCell>
          <TableCell>{e.ip ?? ""}</TableCell>
          <TableCell className="max-w-md">
            <JsonText value={e.detail} />
          </TableCell>
        </TableRow>
      )}
    />
  );
}
