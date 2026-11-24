# 0013 — "Lite" mode: SQLite and in-memory replay store for fast runs and tests

- **Status:** Accepted

## Context
Postgres and Redis are the real stack, but a Docker round-trip makes the inner dev loop and most tests slow.

## Decision
The application targets Postgres. A "lite" mode (`IDP_DATABASE_URL=sqlite+aiosqlite:///...`, empty `IDP_REDIS_URL`) creates tables with `create_all`, and keeps `jti` replay state in memory. Unit, security and e2e tests run in lite mode (`make test`). Integration tests (`make test-pg`, marked `integration`) run the real Alembic migration and flows on Postgres 16 via testcontainers. Two compose files exist: `docker-compose.yml` (production-like, hardened, no dev defaults) and `docker-compose.dev.yml` (overlay: published DB ports, source mounts, reload).

## Alternatives
SQLite-only tests (hides Postgres behaviour); Postgres-only tests (slow loop).

## Consequences
Models must stay portable (generic `JSON`, `Uuid`, lowercase-email CHECK instead of `citext`). Behaviour that only exists in Postgres (arrays, `citext`, `UPDATE … RETURNING` concurrency) must be covered by integration tests. Lite mode is single-process and never for production.
