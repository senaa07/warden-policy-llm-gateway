import { expect, test } from "vitest";
import { filterTools } from "@/pages/admin/toolView";

const tool = (tool_name: string, status: string) => ({ tool_name, status, server: "mail", description: "Sends." });
const tools = [tool("a.send", "quarantined"), tool("b.read", "approved"), tool("c.send", "pending_review")];
const names = (text: string, status: string) => filterTools(tools, text, status).map((t) => t.tool_name);

test("filterTools combines the text and the status filter and keeps the order", () => {
  expect(names("", "all")).toEqual(["a.send", "b.read", "c.send"]);
  expect(names("", "review")).toEqual(["a.send", "c.send"]);
  expect(names(" C.SEND ", "review")).toEqual(["c.send"]);
  expect(names("b.", "approved")).toEqual(["b.read"]);
});
