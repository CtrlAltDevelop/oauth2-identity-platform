# 0008. Redis for short-lived state

Status: Accepted

## Decision
Redis holds only data that is meant to expire: DPoP and assertion `jti` replay keys, rate-limit
counters, the revocation denylist and WebAuthn/MFA challenges. Postgres holds everything that
must survive (users, clients, sessions, tokens, audit). Lite mode replaces Redis with in-process
equivalents (ADR 0013).

## Consequences
Losing Redis loses rate-limit counters and the denylist, not accounts or grants; the denylist
only matters for the minutes an access token can still live. DPoP nonces are stateless (an HMAC
of the time window), so they need no storage at all.
