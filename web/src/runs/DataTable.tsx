import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatNumbers, type TableData } from "@/runs/structured";

const FOLD = 20;
// names of columns whose numbers are labels, not amounts: "448123" must not become "448,123"
const LABEL = /(^|[\s_-])(id|no|nr|number|code|phone|zip|year)$|[a-z]Id$/i;

export function DataTable({
  table: { columns, rows, named },
  caption = "Program output",
}: {
  table: TableData;
  caption?: string;
}) {
  const [all, setAll] = useState(false);
  // a column is numeric when every value it has is a number
  const cols = columns.map((name, j) => {
    const cells = rows.map((r) => r[j]);
    const numeric =
      cells.some((c) => c?.kind === "number") && cells.every((c) => !c || c.kind === "number" || c.kind === "word");
    // in a dict's table the row's name decides like a column name does elsewhere
    const at = cells.flatMap((c, i) => (c?.kind === "number" && !(named && LABEL.test(rows[i]![0]!.text)) ? [i] : []));
    const texts = at.map((i) => cells[i]!.text);
    const formatted = LABEL.test(name) ? texts : formatNumbers(texts, named);
    const text = cells.map((c) => c?.text ?? "");
    at.forEach((i, k) => (text[i] = formatted[k]!));
    return { name, numeric, text };
  });
  const shown = all ? rows.length : Math.min(rows.length, FOLD);
  return (
    <div className="flex min-w-0 flex-col items-start gap-2">
      <Table>
        <TableCaption className="sr-only">
          {caption}, {rows.length} {rows.length === 1 ? "row" : "rows"}
        </TableCaption>
        <TableHeader>
          <TableRow>
            {cols.map((c, j) => (
              <TableHead key={j} className={c.numeric ? "text-right" : undefined}>
                {c.name}
              </TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.slice(0, shown).map((_, i) => (
            <TableRow key={i}>
              {cols.map((c, j) => (
                <TableCell
                  key={j}
                  className={
                    c.numeric
                      ? "text-right tabular-nums"
                      : // a sentence keeps a readable width when a wide table scrolls
                        `break-words whitespace-pre-wrap ${c.text[i]!.length > 24 ? "min-w-48" : ""}`
                  }
                >
                  {c.text[i]}
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {rows.length > FOLD && !all && (
        <Button variant="outline" size="sm" onClick={() => setAll(true)}>
          Show all {rows.length} rows
        </Button>
      )}
    </div>
  );
}
