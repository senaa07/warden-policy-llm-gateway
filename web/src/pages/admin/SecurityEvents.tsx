import { Link } from "react-router-dom";
import type { SecurityEvent } from "@/api/types";
import { JsonText } from "@/components/JsonText";
import { Badge } from "@/components/ui/badge";
import { TableCell, TableRow } from "@/components/ui/table";
import { EventLog } from "@/pages/admin/EventLog";

export function SecurityEvents() {
  return (
    <EventLog<SecurityEvent>
      title="Security events"
      path="security-events"
      heads={["At", "Kind", "Severity", "Run", "Status", "Details"]}
      row={(e) => (
        <TableRow key={e.id}>
          <TableCell className="whitespace-nowrap">{e.at}</TableCell>
          <TableCell>{e.kind}</TableCell>
          <TableCell>
            <Badge variant="outline">{e.severity}</Badge>
          </TableCell>
          <TableCell>
            {e.run_id && (
              <Link className="font-mono underline" to={`/admin/runs/${encodeURIComponent(e.run_id)}/trace`}>
                {e.run_id}
              </Link>
            )}
          </TableCell>
          <TableCell>{e.status}</TableCell>
          <TableCell className="max-w-md">
            <JsonText value={e.details} />
          </TableCell>
        </TableRow>
      )}
    />
  );
}
