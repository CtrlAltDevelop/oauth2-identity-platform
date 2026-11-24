# AGENTS.md — oauth2-identity-platform

Canonical instructions for coding agents. `PROJECT_SPEC.md` is the design source of truth; read the relevant section before implementing a phase.

## Project
OAuth2/OIDC Authorization Server ("IdP") in Python 3.12+, FastAPI, SQLAlchemy 2 async, PostgreSQL 16, Redis 7. Layering: `api → services → domain/infra`, no reverse imports. Protocol logic must be testable without HTTP.

## Status
All phases and the optional extensions are built; ADR 0014 says how far each extension is verified (the Vault keystore, social login and mTLS only against mocks). Tests: 294 default (90.8% coverage) + 12 browser (real Chrome) + the whole suite on real Postgres (299); `docs/testing.md` lists what is not covered. Not done because this environment cannot: the OpenID conformance run, the demo video/GIF, a hosted demo; the Helm chart and Terraform module are unvalidated. Open security items are in `docs/threat-model.md`. Track progress in `PROJECT_SPEC.md` §21.

## Commands
- `make install` — `uv sync` + pre-commit hooks
- `make check` — lint, mypy strict, pytest (cov ≥ 80%, SQLite lite mode), bandit, pip-audit
- `make test-pg` / `make test-pg-all` — Postgres-only tests / the whole suite on real Postgres + Redis (testcontainers, needs Docker); `make test-browser` — Playwright + system Chrome; `make test-all` runs all
- `make lite` — no Docker: SQLite, idp :8000, orders-api :8001, notify-api :8002, demo-web :3000, demo-partner :3001 (`.dev/` holds the generated master key)
- `make up` / `make down` — dev Docker stack (`docker-compose.yml` + `docker-compose.dev.yml`; creates `.env` with a generated `IDP_MASTER_KEY`); `make up-prod` runs the production-like stack; `make seed` loads demo clients into the dev stack; `make create-admin EMAIL=...` bootstraps the first admin; `make demo-attack N=1|2|5` runs attack/defense demos; `make openapi` regenerates `docs/api/openapi.json`
- Run apps with `uvicorn idp.main:create_app --factory` (no import-time app; settings need `IDP_MASTER_KEY`)

## Rules
- TDD: write the failing test first, then the minimal implementation.
- Never write own crypto; JOSE/crypto via libraries. Fail closed on any validation error.
- No secrets in the repo; config via `IDP_*` env vars (`pydantic-settings`).
- Immutable data where practical; functions < 50 lines; files < 800 lines.
- Security-sensitive changes (auth, tokens, sessions, admin) need a security review before merge.
- Commits: `<emoji> <type>(<scope>): <subject>` (types add, fix, refactor, perf, style, test, document, build, ci, chore, ops, revert, release, remove, upgrade); table and rules in `docs/GIT_COMMIT_CONVENTIONS.md` and `.agents/skills/commit/SKILL.md`. No attribution lines. Commit only when asked.
- New project rules go here, not in pointer files.

## Agents and skills (`.agents/`, symlinked from `.claude/`)

| Name | Kind | Use for |
|------|------|---------|
| `start-phase` | skill | Implement a roadmap phase test-first from `PROJECT_SPEC.md` §21 |
| `commit` | skill | Logical emoji Conventional Commits, push only when asked |
| `code-reviewer` | agent | Read-only diff review (protocol and token security first) |
| `verifier` | agent | Run lint, types, tests, bandit, pip-audit, compose config |
| `test-writer` | agent | Write unit, integration and attack tests |
| `phase-auditor` | agent | Audit code against a phase's checklist and security scenarios |
| `docs-sync` | agent | Keep spec, README, ADRs and docs true after changes |

Ported and adapted from the sibling `taskforge` repo's `.agents` (not ported: `proto-regen`, there is no gRPC here).

## Docs

- `PROJECT_SPEC.md` — design source of truth and roadmap.
- `docs/adr/` — decisions. `docs/phase-template.md` — optional per-phase detail docs in `docs/phases/`.
- `docs/GIT_COMMIT_CONVENTIONS.md`, `docs/accessibility-checklist.md` (login and admin UI release gate).
- `CONTRIBUTING.md`, `SECURITY.md`, `.github/` templates and Dependabot.
