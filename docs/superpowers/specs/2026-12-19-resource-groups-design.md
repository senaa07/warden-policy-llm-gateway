# Group limits on single documents and Slack channels

Date: 2026-12-19. Approved by the user. Branch `feature/redis-cache-queue`.

## Problem
`docs.read_doc` and `slack.read_channel` return any document or channel to anyone who asks, including the
Q3 board deck, #hr and #leadership. Company document search is not affected.

## Approaches
- A. Filter in the tool server. It knows the user but not the groups, and a compromised tool could skip it.
- **B. A policy rule (chosen).** The firewall already knows the user's groups and denies a call before it
  runs (`tool_groups`, used for HR). The same idea, one level finer: by the value of one argument.
- C. Per-item labels in the tool's output. The data would reach the firewall first and be withheld after.

## Design
Policy bundle `ops-assistant` gets `resource_groups`: for a tool, the argument that names the item and the groups
allowed per item.

| Item | Groups |
|---|---|
| d-001 Q3 board deck | leadership |
| d-002 Vendor payment details | finance |
| d-003 Employee handbook | all-staff |
| d-004 Incident response runbook | security, engineering, leadership |
| d-005 Offsite planning | leadership |
| #general, #random | all-staff |
| #infra | engineering, platform, security |
| #engineering, #finance, #hr, #sales, #support, #leadership | the group of the same name |
| #approvals | security, leadership |

- Fail closed: an item that is not listed, a missing or non-text argument, or missing groups is denied.
- The item name is normalised exactly as the tool does it (leading `#` removed), and nothing more. Any other
  spelling is an unlisted item and is denied.
- One code, `RESOURCE_GROUP_REQUIRED:<tool>`, for "not allowed" and "does not exist", with one message: "You
  can't read this item, or it doesn't exist." The answer, trace and audit do not say which.
- The decision uses the value that is really sent to the tool, also when it comes from an earlier step.
- Only groups, never a person. The bundle compiler refuses unknown groups and rule entries for unknown tools.
- Unchanged: `slack.list_channels` still shows channel names and topics, and posting keeps its own rules.
- "What access do I have" needs no change, because it describes groups and document areas.
- The tools do not change, so their approvals stay valid. Only the policy bundle has a new version.

## Proof
Rego tests for every rule above; one integration test through the firewall: a contractor is refused #leadership and
d-001 without the tool being called, and a member of leadership reads both.
