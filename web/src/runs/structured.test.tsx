import { cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Answer } from "./Answer";
import type { Ref } from "./events";
import { DataTable } from "./DataTable";
import { formatNumbers, recordsTable, splitOutput, type TableData } from "./structured";
import { useRunEvents } from "./useRunEvents";

const reveal = vi.hoisted(() => ({ value: {} as unknown }));
vi.mock("@/api/client", async (orig) => ({
  ...(await orig<typeof import("@/api/client")>()),
  api: async () => reveal.value,
}));
afterEach(cleanup);

// the user's example, as print(t) wrote it
const SPEND =
  "{'Example Utilities GmbH': 118.4, 'Fictional Retail GmbH': -34100.0, 'Brightline Freight': 9000.0, " +
  "'Acme Office Rent (Example Landlord)': 6400.0, 'Examplehost AG': 89.99, 'Sample Partners': -12800.0, " +
  "'Venue Example Events': 1450.5, 'Muster Legal LLP': 780.0, 'Example Office Supplies': 212.3}\n";

// tables as [columns, ...rows of raw texts], text segments as strings
const read = (s: string) =>
  splitOutput(s).map((p) =>
    p.kind === "text" ? p.text : [p.table.columns, ...p.table.rows.map((r) => r.map((c) => c?.text ?? ""))],
  );

describe("splitOutput", () => {
  it.each([
    ['{"a": 1, "b": null}', [[["Name", "Value"], ["a", "1"], ["b", "null"]]]],
    // quotes, apostrophes, escapes and unicode in names; key order is the data's
    [
      `{"O'Brien": 1, 'say "hi"': 2, 'it\\'s \\x41 \\u00e9 😀': True, '10': None, '2': -1e+20}`,
      [[["Name", "Value"], ["O'Brien", "1"], ['say "hi"', "2"], ["it's A é 😀", "True"], ["10", "None"], ["2", "-1e+20"]]],
    ],
    ["[{'n': 'a', 'v': 1}, {'v': 2, 'w': False}]", [[["n", "v", "w"], ["a", "1", ""], ["", "2", "False"]]]],
    ["[('a', 1), ('b', 2)]", [[["Column 1", "Column 2"], ["a", "1"], ["b", "2"]]]],
    ["(12345678901234567890,)", [[["Value"], ["12345678901234567890"]]]],
    ['[\n  {\n    "a": 1\n  }\n]', [[["a"], ["1"]]]],
    ["Total: 5\n{'a': 1}\nDone [ok]\n", ["Total: 5", [["Name", "Value"], ["a", "1"]], "Done [ok]"]],
  ])("reads %s", (input, expected) => {
    expect(read(input)).toEqual(expected);
  });

  it.each([
    "Spend: {'a': 1}", // data must start its line
    "{'a': 1} and more",
    "{'a': 1,",
    "{'a': nan}",
    "{'a': float('inf')}",
    "{'a': 1, 'a': 2}", // a value would be lost
    "{'a': {'b': 1}}", // nested: no honest flat table
    "[[1, 2], [3]]",
    "{'a': 007}",
    "[np.float64(1.0)]",
    "[1, 2, ...]",
    "{}",
    `${"[".repeat(5000)}${"]".repeat(5000)}`,
    `[${"1,".repeat(1001)}]`,
    `[${"1,".repeat(60_000)}]`,
    "[1,\n".repeat(20_000),
    "plain words",
  ])("keeps text as it is: %s", (input) => {
    expect(splitOutput(input)).toEqual([{ kind: "text", text: input }]);
  });

  it("writes a column's numbers alike without rounding", () => {
    expect(formatNumbers(["118.4", "-34100.0", "89.99", "780"])).toEqual(["118.40", "−34,100.00", "89.99", "780.00"]);
    expect(formatNumbers(["2025", "2026"])).toEqual(["2025", "2026"]);
    expect(formatNumbers(["0.1234567", "1.5"])).toEqual(["0.1234567", "1.5"]);
    expect(formatNumbers(["123456789012345678901"])).toEqual(["123,456,789,012,345,678,901"]);
  });
});

it("shows a python result as text, a folded table and the chart", async () => {
  const many = Array.from({ length: 25 }, (_, i) => `'<b>${i}': ${i}`).join(", ");
  reveal.value = {
    state: "shown",
    content: `Total: 5\n{${many}}`,
    python: { failed: false, images: [{ name: "spend.png", file_id: "f1" }] },
  };
  const part = { value_id: "v1", confidentiality: "internal", integrity: "untrusted", readers: [] };
  const { container } = render(
    <QueryClientProvider client={new QueryClient()}>
      <Answer runId="r1" parts={[part as unknown as Ref]} />
    </QueryClientProvider>,
  );
  await screen.findByRole("table", { name: "Program output, 25 rows" });
  expect(screen.getByText("Total: 5")).toBeTruthy();
  expect(screen.queryByText("<b>24")).toBeNull();
  expect(container.querySelector("b")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show all 25 rows" }));
  expect(screen.getByText("<b>24")).toBeTruthy();
  expect(screen.getByRole("img").getAttribute("alt")).toContain("spend.png");
});

it("reads the user's example as nine rows", () => {
  expect(read(SPEND)).toMatchObject([{ length: 10 }]);
});

it("leaves the numbers of an id column as they are", () => {
  render(<DataTable table={(splitOutput('[{"invoice_id": 448123, "amount": 12500}]')[0] as { table: TableData }).table} />);
  expect(screen.getByText("448123")).toBeTruthy();
  expect(screen.getByText("12,500")).toBeTruthy();
});

const tableOf = (output: string) => (splitOutput(output)[0] as { table: TableData }).table;
const cellTexts = () => screen.getAllByRole("cell").map((c) => c.textContent);

it("lets a dict's row name decide how its number is written", () => {
  render(<DataTable table={tableOf("{'year': 2026, 'employee_id': 448123, 'count': 3, 'total': 12345.5}")} />);
  expect(cellTexts()).toEqual(["year", "2026", "employee_id", "448123", "count", "3", "total", "12,345.5"]);
  cleanup();
  render(<DataTable table={tableOf(SPEND)} />);
  expect(cellTexts()).toEqual(expect.arrayContaining(["118.40", "−34,100.00", "780.00"]));
});

it("keeps every column of a tool's records, and nested values as text", () => {
  const record = Object.fromEntries(Array.from({ length: 13 }, (_, i) => [`c${i}`, i]));
  expect(recordsTable([record])?.columns).toHaveLength(13);
  expect(recordsTable([{ a: { b: 1 }, n: null }])?.rows[0]?.map((c) => c?.text)).toEqual(['{"b":1}', ""]);
  // over the limit: no table, so the caller shows the whole content as text
  expect(recordsTable([Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`c${i}`, i]))])).toBeNull();
});

it("goes on listening while a run has ended_at but no final status", async () => {
  const close = vi.fn();
  let fail = () => {};
  vi.stubGlobal(
    "EventSource",
    class {
      static CLOSED = 2;
      readyState = 0;
      close = close;
      addEventListener(type: string, f: () => void) {
        if (type === "error") fail = f;
      }
    },
  );
  reveal.value = { status: "running", ended_at: "2026-12-23T10:00:00Z" };
  const { result } = renderHook(() => useRunEvents("r1"));
  fail();
  await new Promise((done) => setTimeout(done));
  expect(result.current.ended).toBe(false);
  expect(close).not.toHaveBeenCalled();
  reveal.value = { status: "failed", ended_at: "2026-12-23T10:00:00Z" };
  fail();
  await waitFor(() => expect(result.current.ended).toBe(true));
  vi.unstubAllGlobals();
});
