# 0002 — ES256 as the default signing algorithm

- **Status:** Accepted

## Context
Tokens are verified by many Resource Servers; signature size and verify speed matter, and algorithm confusion must be impossible.

## Decision
Default to ES256 (P-256). RS256 supported for compatibility. Verifiers use an explicit `alg` allowlist per RFC 8725.

## Alternatives
RS256 only (larger keys/signatures); EdDSA (smaller ecosystem support among OIDC clients).

## Consequences
Small tokens and fast signing. Some legacy clients need RS256, so the keystore supports both.
