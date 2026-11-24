# 0012 — Monorepo layout and the `resource_guard` library

- **Status:** Accepted

## Context
Several Resource Servers must verify tokens identically; a subtle difference between copies is a security bug.

## Decision
One uv workspace monorepo (`services/*`, `libs/*`). Token verification, JWKS caching and scope guards live once in `libs/resource_guard`; every Resource Server depends on it. `resource_guard.testing.FakeIssuer` lets services test against minted tokens without running the IdP. Docker images install workspace packages with `uv pip install --no-sources` because workspace sources do not resolve outside the repo.

## Alternatives
Separate repos per service (version drift); copy-pasted verification code (divergence risk).

## Consequences
One place to fix and test token validation. All services share one lockfile and one CI.
