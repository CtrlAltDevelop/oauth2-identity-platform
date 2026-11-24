# 0011. Audit log with a hash chain

Status: Accepted

## Decision
`audit_log` is append-only. Each row stores `prev_hash` and `hash = SHA-256(prev_hash + the
row's canonical fields)`. `GET /admin/audit/verify` (and the panel's button) recomputes the
chain and names the first broken row. Secrets and token-like keys are stripped from `details`.
Writers are serialised with a Postgres advisory lock so the chain cannot fork.

## Consequences
Editing or deleting a row, or reordering rows, is detectable, but an attacker with write access
who rewrites the whole tail can still forge a consistent chain: for that, ship the latest hash
somewhere they cannot write (a log service, or a signed daily checkpoint). Not built here.
