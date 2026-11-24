# 0004 — Access token is a short-lived JWT; refresh token is opaque

- **Status:** Accepted (access-token half implemented in Phase 1; refresh tokens arrive in Phase 3)

## Context
Resource Servers must validate tokens without calling the IdP on every request, while refresh tokens must be revocable and rotation-checked.

## Decision
Access tokens are JWTs per RFC 9068 (`typ: at+jwt`, ES256, `aud` = one resource, default 5 min, hard cap 15 min). Refresh tokens will be opaque random values stored only as hashes.

## Alternatives
- Opaque access tokens + introspection on every call: simpler revocation, but couples every request to the IdP.
- JWT refresh tokens: cannot be rotated or reuse-detected without server state anyway.

## Consequences
Revocation of an access token is delayed up to its lifetime unless the denylist or introspection mode is used (Phase 3, ADR 0006). Resource Servers need a JWKS cache (`resource_guard`).
