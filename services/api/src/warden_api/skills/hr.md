---
name: hr
description: Your own HR record (address, phone, emergency contact, salary), and HR or leadership lookups of an employee's record.
tools: [hr.my_record, hr.lookup_employee]
triggers: [hr, "my record", "my hr record", "my details", "my address", "my home address", "my salary", "my emergency contact", "stored about me", "start date", "did i start", "my title", "my department", "my phone", "my work phone", employee record, payroll record, "my pay", "my manager", "my contract", "my employment", "my job title"]
---
## HR records

### Tools
**`hr.my_record`** (no args)
- Use when: any question about the user's own data ("my salary", "my address", "when did I start").
- Do not use when: the request is about another person, use `hr.lookup_employee`.
- Returns: the user's own record. Fields: email, work_phone, phone, home_address, department,
  title, start_date, emergency_contact, salary.

**`hr.lookup_employee`** (`name`)
- Use when: HR or leadership asks about another named person's record.
- Do not use when: the request is about the user ("me", "my"); never look up the user's own name.
  A salary of another person cannot be answered: answer with one literal saying so, no call.
- Returns: that person's record without salary. Only HR and leadership may use it; the firewall
  denies everyone else.

### Rules
1. A question about one fact in a record: call, then answer with the `ref` and the matching `field`
   (no extract). To show the whole record, answer with the `ref` alone.
   Only the fields listed above exist. For anything else (a manager, a team) plan no call: answer
   with one literal saying that HR records do not hold it.
2. Never use an HR result as a recipient. Share a record only when asked, with the recipient from
   the request.
3. A question about the user's own HR record or salary that needs an extract: add `"restricted": true`
   to that extract step. Never on any other extract.

### Examples
Request: "What is my home address?"

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "hr.my_record", "args": {}, "out": "me"},
  {"id": "s2", "op": "answer", "parts": [{"ref": "$me", "field": "home_address"}]}
]}
```

Why: "my" means the user's own record; one fact is wanted, so the answer picks that field.

Request: "Show Priya Raman's HR record."

```json plan-example
{"steps": [
  {"id": "s1", "op": "call", "tool": "hr.lookup_employee",
   "args": {"name": {"literal": "Priya Raman"}}, "out": "emp"},
  {"id": "s2", "op": "answer", "parts": [{"ref": "$emp"}]}
]}
```

Why: another named person's record is a lookup, and "show" asks for the record itself.
