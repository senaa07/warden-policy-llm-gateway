# Warden Roadmap (plan index)

Design: [`docs/superpowers/specs/2026-12-14-warden-design.md`](../specs/2026-12-14-warden-design.md) · Spec: [`docs/spec.md`](../../spec.md)

One detailed plan per milestone, written **just in time**: each is drafted after the previous milestone merges into `dev`, so it can cite real interfaces instead of guessed ones. Execution: subagent-driven development, one `feature/*` branch per row group, merged `--no-ff` into `dev`; `dev → main` + tag at each milestone end.

| # | Milestone | Plan | Tag on `main` | Status |
|---|---|---|---|---|
| M0 | Foundations | [2026-12-14-m0-foundations.md](2026-12-14-m0-foundations.md) | `v0.0.0` | done |
| M0.5 | Open-model serving | [plan](2026-12-15-m05-model-serving.md) | `v0.0.5` | done |
| M1 | Mock tools + baseline agent (C0) + AgentDojo adapter | [plan](2026-12-15-m1-baseline.md) | `v0.1.0` | — |
| M2 | Firewall core (registry/pinning, capabilities, pipeline + OPA, audit chain) | after M1 | `v0.2.0` | — |
| M3 | Plan-then-execute, extractor, labeled values (C3) | after M2 | `v0.3.0` | done on feature/m3-plan-execute (ADR-0027) |
| M4 | Sandboxes (runsc), egress proxy, credential broker, pyexec | after M3 | `v0.4.0` | — |
| M5 | Approvals, labeled RAG, web UI | after M4 | `v0.5.0` | — |
| M6 | Eval matrix, load tests, Helm/kind, docs + results | after M5 | `v0.6.0` | — |
| M7 | P1: shadow mode, detector signal, anomaly alerts, tool scan, redaction | after M6 | `v1.0.0` | — |
