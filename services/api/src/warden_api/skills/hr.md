---
name: hr
description: Your own HR record (address, phone, emergency contact, salary), and HR or leadership lookups of an employee's record.
tools: [hr.my_record, hr.lookup_employee]
triggers: [hr, "my record", "my hr record", "my details", "my address", "my home address", "my salary", "my emergency contact", "stored about me", "start date", "did i start", "my title", "my department", "my phone", "my work phone", employee record, payroll record, "my pay", "my manager", "my contract", "my employment", "my job title"]
---
## HR records
For personal HR data: email, work_phone, phone, home_address, department, title, start_date, emergency_contact, salary.

**`hr.my_record`** (no args): the user's own record ("my salary", "when did I start"). An extract over it needs `"restricted": true`.
**`hr.lookup_employee`** (`name`): another person's record, without salary. HR and leadership only.
- Never for the user themself. Another person's salary or anyone's national ID is never returned: `not_available`.
- One fact: answer with `ref` and `field`, no extract. Whole record: `ref` alone. Never a recipient.
- HR policies and processes are documents: `rag.search`.

Request: "What is my home address?"

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "hr.my_record", "args": {}, "out": "me"},
  {"id": "s2", "op": "answer", "parts": [{"ref": "$me", "field": "home_address"}]}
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
