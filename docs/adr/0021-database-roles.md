# ADR-0021: database roles

Status: Accepted (interim; revised in M2)

## Context
M0 services share one Postgres. Per-service least-privilege roles need the table layout from design section 5.4, which is not final.

## Decision
In M0 every service connects as the owner role. In M2, before the audit chain (ADR-0006) lands, we add one role per service with grants matching the section 5.4 table ownership. Only the firewall can append to audit tables, and nothing gets UPDATE or DELETE on them. Migrations (ADR-0015) keep running as the owner.

## Consequences
- Until M2 any service can read or alter any table; acceptable with no real data.
- The audit chain must not ship before the roles do.
