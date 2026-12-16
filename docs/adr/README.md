# Architecture decision records

| ADR | Title | Status |
|---|---|---|
| [0001](0001-litellm-gateway.md) | LiteLLM as the LLM gateway | Accepted |
| [0002](0002-json-plan-dsl.md) | JSON plan DSL instead of a restricted Python interpreter | Accepted |
| [0003](0003-opa-rego-policy.md) | OPA/Rego for policy | Accepted |
| [0004](0004-langfuse-runtime-langsmith-evals.md) | Langfuse for runtime, LangSmith for evals | Accepted |
| [0005](0005-gvisor-over-firecracker.md) | gVisor over Firecracker for v1 | Accepted |
| [0006](0006-audit-hash-chains.md) | Write-ahead audit, per-run hash chains, daily Merkle anchor | Accepted |
| [0007](0007-claude-only-paid-component.md) | Claude is the only paid component | Accepted (amended by ADR-016) |
| [0008](0008-model-serving-service.md) | A dedicated serving service in front of Ollama | Accepted |
| [0009](0009-scripted-llm-in-ci.md) | CI uses a scripted LLM; real-model evals are local only | Accepted |
| [0010](0010-go-trusted-core-opa.md) | Go trusted core with embedded OPA | Accepted |
| [0011](0011-colima-runsc-only.md) | Colima + runsc as the only container runtime | Accepted |
| [0012](0012-go-egress-proxy.md) | Go egress proxy instead of Squid | Accepted |
| [0013](0013-broker-credentials-mcp-meta.md) | Broker credentials via MCP `_meta` instead of tmpfs files | Accepted |
| [0014](0014-planner-sees-system-metadata-only.md) | Planner sees only system-generated value metadata | Accepted |
| [0015](0015-dbmate-migrations.md) | dbmate for SQL migrations shared by Go and Python | Accepted |
| [0016](0016-claude-max-subscription.md) | Claude through the Max subscription instead of the Anthropic API | Accepted |
| [0017](0017-seaweedfs-instead-of-minio.md) | SeaweedFS instead of MinIO | Accepted |
| [0018](0018-env-files-layering.md) | env files: env.example defaults + .env overrides | Accepted |
| [0019](0019-network-topology.md) | Network topology in M0 | Superseded by 0028 |
| [0020](0020-service-authentication.md) | Service authentication with a shared HS256 secret | Accepted |
| [0021](0021-database-roles.md) | Database roles | Accepted |
| [0022](0022-gateway-error-envelope.md) | Gateway error envelope | Accepted |
| [0023](0023-model-serving-metrics-and-approval.md) | Model serving: metrics, approval, role-based routing | Accepted |
| [0024](0024-m1-baseline-and-eval-harness.md) | M1 baseline and eval harness | Accepted |
| [0025](0025-firewall-core.md) | M2 firewall core: decisions and accepted deviations | Accepted |
| [0026](0026-extractor-bar-088.md) | Extractor bar 0.88 and quarantined extractor client | Accepted |
| [0027](0027-plan-then-execute.md) | M3 plan-then-execute: decisions and accepted deviations | Accepted |
| [0028](0028-sandboxes-and-egress.md) | M4 sandboxes, egress proxy, internal network and edge relay | Accepted |
