# Rule-based groups: no person named in a document

Date: 2026-12-19. Branch `feature/redis-cache-queue`. Requested by the user: access comes from groups
and rules ("finance AND leadership"), never from a name, also for a position held by one person.

## Today
Four documents name people. Everything else uses groups.

| Document | Readers today | Readers after | People (unchanged) |
|---|---|---|---|
| finance/payroll-totals-2026.md | dana, maya | finance-leadership, ceo | dana, maya |
| leadership/ma-pipeline.md | maya, dana, hana | finance-leadership, legal-leadership, ceo | dana, hana, maya |
| finance/audit-findings-2025.md | dana, maya, legal | finance-leadership, legal, ceo | dana, hana, maya |
| hr/review-calibration-2026.md | hr, maya | hr, ceo | farah, george, sec, maya |

## Approaches
- A. AND expressions inside `readers`: every reader check (SQL, Go, Rego, UI) must learn a new
  syntax. Many places to get wrong in a security path.
- **B. Rule-based groups (chosen).** A group whose members follow from a rule: in ALL of the named
  groups. Postgres keeps the membership rows, so every existing reader check works unchanged. This is
  how directory products do it (dynamic groups).
- C. Only position groups (cfo, ceo): a new finance leader would need a manual step, which is what the
  user wants to avoid.

## Design
- Table `group_rules(group_id PK -> principals, requires text[])`: at least 2 distinct existing groups,
  none of them rule-based (no chains, no cycles). Enforced in the database.
- `group:finance-leadership` = finance AND leadership. `group:legal-leadership` = legal AND leadership.
- `group:ceo`: a position group with ordinary membership (maya). When the CEO changes, an admin moves
  the membership; no document changes. Other positions are added when a document needs them.
- Triggers recompute the rule-based rows of the affected people in the same transaction as any change
  to `group_members` or `group_rules`. A direct insert or delete on a rule-based group is refused.
- Disabled users are handled by the existing checks, as for every group.
- `documents.readers` and `chunks.readers` accept only `public` or `group:<name>`: CHECK constraints, and
  ingest refuses a person with a clear message. Values in the firewall may still name a person
  (one's own question or HR record): that is personal data, not a document rule.
- Migration: create the groups, rules and memberships, rewrite the four documents and their chunks, then
  add the constraints, in one transaction. The corpus files change to match. Down restores the names.
- Admin users page and API: rule-based groups are shown as "automatic: finance + leadership", cannot be
  ticked, and are left alone when an admin saves other groups. Audit events list the groups the admin
  changed; the automatic result is visible on the user.
- "What access do I have" lists them like any other group.

## Proof
For every document and every one of the 14 people: access before equals access after. Add someone to
finance and leadership: they can read the payroll totals at once. Remove either: access is gone at once, and
a saved answer is no longer served.

## Known limit
Values the firewall stored before the migration (a retrieved chunk of one of the four documents) still
carry the person names in their labels. They are old results of that person's own runs and expire within
30 days; they are not relabelled. A person who leaves a required group after the migration can therefore still
open such an old stored value until it expires. Runs after the migration keep the group label, which is
expanded again on every read.
