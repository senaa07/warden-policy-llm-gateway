# ADR-0019: network topology in M0

Status: Superseded by [ADR-0028](0028-sandboxes-and-egress.md)

## Context
The gateway must reach Anthropic, and model-serving must reach Ollama on the host. The design wants an internal-only core network.

## Decision
M0 runs every service on one `core` network (plus `toolnet` for the tool-facing service). `core` is not `internal: true`, because that would block the gateway and model-serving. Host ports bind 127.0.0.1 only.

M4 splits it:
- `llm-egress`: a non-internal network attached only to the gateway.
- model-serving reaches host Ollama via `host-gateway` only, not via a general egress network.
- `core` becomes `internal: true`.
- The firewall is never attached to an internet-routable network.

## Consequences
- Risk until M4: any container can reach the internet, so a compromised service could exfiltrate data. M0 handles no real secrets or user data beyond dev values.
- Egress enforcement (ADR-0012) is not yet load-bearing; do not rely on the network as a boundary before M4.
