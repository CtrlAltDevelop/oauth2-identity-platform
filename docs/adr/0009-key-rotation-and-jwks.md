# 0009. Key rotation and the JWKS

Status: Accepted

## Decision
Signing keys have states `active`, `retired`, `revoked` (and `next`, reserved). Rotation makes a
new key active and keeps the old one in the JWKS as `retired` until its tokens have expired.
Emergency revoke drops a key from the JWKS at once (revoking the active key rotates first).
Both are two-person actions. Private keys are encrypted with AES-256-GCM under the master key,
with the `kid` as associated data. Resource servers cache the JWKS, refresh on an unknown `kid`
(rate limited) and stop trusting a cache older than an hour.

## Alternatives
KMS/HSM-backed keys (never leave the module): not built; the keystore is the seam to add it.

## Consequences
The master key is the crown jewel: see `docs/operations.md` for rotation and recovery.
