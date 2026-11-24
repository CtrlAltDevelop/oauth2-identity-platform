# 0006. Revocation: short lifetime plus an optional denylist

Status: Accepted

## Context
Access tokens are self-contained JWTs, so a resource server cannot learn of a revocation unless
it asks or is told.

## Decision
Access tokens live 5 minutes (15 at most). Revocation adds Redis keys `deny:jti:`, `deny:sid:`
and `deny:client:` that expire with the longest token they can affect. `resource_guard` has
three modes: `none` (default, stateless), `denylist` (one Redis lookup) and `introspect`
(one call to `/introspect`). A checker that cannot answer fails closed.

## Alternatives
Always introspect (a network call per request), or long-lived tokens with a big denylist.

## Consequences
With `none`, a revoked session's access token works for up to its remaining lifetime; sensitive
resources should use `denylist` or `introspect`. Un-suspending an app does not clear its
`deny:client:` key until it expires (up to 15 minutes).
