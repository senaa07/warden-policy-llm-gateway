# ADR-0020: service authentication with a shared HS256 secret

Status: Accepted (interim; revised in M2)

## Context
The design calls for per-pair service secrets. M0 has only skeleton endpoints and needed one working token scheme quickly.

## Decision
All services share one HS256 `WARDEN_SERVICE_SECRET`; tokens carry caller and audience claims. The risk is that any holder can mint a token as any caller. (Superseded for the firewall and sandbox manager by per-caller keys, ADR-0030.)

Before the firewall exposes real endpoints (M2) we move to per-callee secrets, or EdDSA with a keypair per service so verifiers hold only public keys. The verifier will also bound lifetime: require `iat` and reject tokens with `exp - iat > 65 s`.

## Consequences
- Until M2 a compromise of any service compromises service-to-service identity.
- The shared secret must stay out of images and logs (see ADR-0018 and .dockerignore).
- Token minting/verification stays behind the warden-common and `auth` packages, so the switch is local.
