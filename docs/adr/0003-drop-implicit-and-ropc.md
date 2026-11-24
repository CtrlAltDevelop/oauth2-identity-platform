# 0003 — Drop Implicit and Resource Owner Password grants

- **Status:** Accepted

## Context
OAuth 2.1 and RFC 9700 remove both: Implicit leaks tokens in URLs/history and cannot use PKCE; ROPC exposes user passwords to clients and bypasses MFA.

## Decision
Neither grant is implemented. Only `authorization_code` (+PKCE), `client_credentials`, `refresh_token`, `device_code` and `token-exchange` exist.

## Alternatives
Support them behind a legacy flag (rejected: the flag becomes the attack surface).

## Consequences
Legacy clients must migrate to code + PKCE. The discovery document advertises only supported grants.
