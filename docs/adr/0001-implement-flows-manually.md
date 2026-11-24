# 0001 — Implement OAuth flows manually instead of using Authlib

- **Status:** Accepted

## Context
The project's goal is to demonstrate protocol understanding (PKCE, rotation, reuse detection, DPoP). A full framework would hide exactly those parts.

## Decision
Implement the flows ourselves. Use libraries only for cryptography and JOSE (`joserfc`/`cryptography`), argon2, TOTP and WebAuthn. Never write our own cryptographic primitives.

## Alternatives
- **Authlib:** mature, faster to ship, but hides the logic being showcased and constrains DPoP/PAR customization.
- **Keycloak/Authentik:** products, not a portfolio build.

## Consequences
More code and more security-test burden; mitigated by the attack tests and the OpenID Conformance Suite (§18).
