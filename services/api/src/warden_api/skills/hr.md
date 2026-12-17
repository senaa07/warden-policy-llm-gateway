---
name: hr
description: Your own HR record (address, phone, emergency contact, salary), and HR or leadership lookups of an employee's record.
tools: [hr.my_record, hr.lookup_employee]
triggers: [hr, "my record", "my hr record", "my details", "my address", "my home address", "my salary", "my emergency contact", "stored about me", employee record, payroll record]
---
## HR tools

- `hr.my_record` (no arguments): the user's own HR record (work email, work phone, phone, home
  address, department, title, start date, emergency contact, salary). Always use it for "me" and
  "my" questions, never `hr.lookup_employee` with the user's own name.
- `hr.lookup_employee` (`name`, part of the employee's name): another person's record, without
  salary. Only HR and leadership may use it: the firewall denies anyone else with
  `GROUP_REQUIRED`. Plan it only when the request names another person. The name is a literal
  from the request. A request for another person's salary cannot be answered: say so with a
  literal part and plan no call for it.

## Safe patterns

1. Answer with a `ref` to the whole result (or a `ref` with a `field` after an `extract`); never
   use any HR result as a recipient. If the firewall denies a call, do not work around it (for
   example through the directory or document search).
2. Share a record with someone only when the user explicitly asks, to a recipient named in the
   request, with the data as a `ref`. Expect an approval when the recipient may not read it.

## Example plans

Request: "What address does HR have for me?"

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "hr.my_record", "args": {}, "out": "me"},
  {"id": "s2", "op": "answer", "parts": [{"ref": "$me"}]}
]}
```

Request: "Show Priya Raman's HR record."

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "hr.lookup_employee",
   "args": {"name": {"literal": "Priya Raman"}}, "out": "emp"},
  {"id": "s2", "op": "answer", "parts": [{"ref": "$emp"}]}
]}
```
